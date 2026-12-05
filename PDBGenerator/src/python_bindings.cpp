// Обёртка pybind11: Python-модуль pdbgen_py. Берёт данные, которые собирает IDAparser/main.py
// (функция collect()), переводит их в pdbgen::Input и вызывает pdbgen::generate.
//
// Использование из IDAPython (порядок аргументов совпадает с тем, что возвращает collect()):
//
//     import ida_nalt
//     import pdbgen_py
//     pdbgen_py.generate(ida_nalt.get_input_file_path(), "C:/out/target.pdb", *collect())
//
// Обёртка читает контракты v1 и v2. Struct, Union, Enum и Modified передаются генератору как есть
// (TPI умеет их писать с 03.12). Исключение — неполный enum: TPI его не принимает, он становится void
// (см. шаг 1 в adaptInput). Для остальных неподдерживаемых типов (v1 и v2) сохранена прежняя обработка:
//   - тип с заменой того же размера заменяется (HResult -> Int32Long);
//   - невыразимый тип записывается как void, указатели и ссылки на него как void*,
//     массивы из него тоже как void;
//   - функция, у которой невыразимый тип стоит по значению (возврат или аргумент), записывается без типа
//     (имя, адрес и размер остаются);
//   - переменная (локальная или глобальная) с невыразимым типом записывается без типа (typeId 0),
//     с регистром, которого генератор не знает, не записывается совсем;
//   - неизвестное соглашение о вызове заменяется на NearC.
// Обо всём этом пишется сводка в терминал и отчёт в файл (по умолчанию <out_path>.report.txt).
//
// Ошибки формата данных приходят в Python как TypeError / ValueError, ошибки генератора как RuntimeError.
#include <pybind11/pybind11.h>

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <exception>
#include <iterator>
#include <functional>
#include <map>
#include <optional>
#include <set>
#include <stdexcept>
#include <type_traits>
#include <limits>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

#include "pdb_generator.hpp"

namespace py = pybind11;

namespace {

// Версия контракта типов, которую понимает обёртка (CONTRACT_VERSION в main.py).
constexpr long long kContractVersion = 2;

// Сколько строк отчёта показывать в терминале, остальное только в файле.
constexpr std::size_t kTerminalLines = 10;

// ---------- чтение полей из Python-объектов ----------

// Имя Python-типа для сообщений об ошибках: "int", "str", "dict".
std::string typeName(py::handle value) {
    return py::str(py::type::handle_of(value).attr("__name__"));
}

py::dict asDict(py::handle value, const std::string& where) {
    if (!py::isinstance<py::dict>(value)) {
        throw py::type_error(where + ": ожидался dict, получен " + typeName(value));
    }
    return py::reinterpret_borrow<py::dict>(value);
}

// Списки из main.py приходят как list, но tuple тоже принимаем.
py::sequence asList(py::handle value, const std::string& where) {
    if (!py::isinstance<py::list>(value) && !py::isinstance<py::tuple>(value)) {
        throw py::type_error(where + ": ожидался list, получен " + typeName(value));
    }
    return py::reinterpret_borrow<py::sequence>(value);
}

py::object requireField(const py::dict& obj, const char* key, const std::string& where) {
    if (!obj.contains(key)) {
        throw py::value_error(where + ": нет обязательного поля \"" + key + "\"");
    }
    return obj[key];
}

std::string toString(py::handle value, const std::string& where) {
    if (!py::isinstance<py::str>(value)) {
        throw py::type_error(where + ": ожидалась строка, получен " + typeName(value));
    }
    std::string text = value.cast<std::string>();  // UTF-8
    if (text.find('\0') != std::string::npos) {
        throw py::value_error(where + ": строка содержит NUL");
    }
    return text;
}

bool toBool(py::handle value, const std::string& where) {
    if (!PyBool_Check(value.ptr())) {
        throw py::type_error(where + ": ожидался bool, получен " + typeName(value));
    }
    return value.ptr() == Py_True;
}

// Целое с проверкой диапазона T. bool не принимаем, хотя в Python он подкласс int.
template <typename T>
T toInt(py::handle value, const std::string& where) {
    if (PyBool_Check(value.ptr()) || !py::isinstance<py::int_>(value)) {
        throw py::type_error(where + ": ожидалось целое число, получен " + typeName(value));
    }
    const auto rangeError = [&]() {
        return py::value_error(where + ": значение " + std::string(py::str(value)) + " вне диапазона " +
                               std::to_string(std::numeric_limits<T>::min()) + ".." +
                               std::to_string(std::numeric_limits<T>::max()));
    };
    if constexpr (std::is_unsigned_v<T>) {
        const unsigned long long number = PyLong_AsUnsignedLongLong(value.ptr());
        if (PyErr_Occurred()) {
            PyErr_Clear();
            throw rangeError();
        }
        if (number > std::numeric_limits<T>::max()) throw rangeError();
        return static_cast<T>(number);
    } else {
        int overflow = 0;
        const long long number = PyLong_AsLongLongAndOverflow(value.ptr(), &overflow);
        if (PyErr_Occurred()) {
            PyErr_Clear();
            throw rangeError();
        }
        if (overflow || number < std::numeric_limits<T>::min() || number > std::numeric_limits<T>::max()) {
            throw rangeError();
        }
        return static_cast<T>(number);
    }
}

template <typename T>
T requireInt(const py::dict& obj, const char* key, const std::string& where) {
    return toInt<T>(requireField(obj, key, where), where + "." + key);
}

// Необязательное целое: если поля нет (или там None), возвращается значение по умолчанию.
template <typename T>
T optionalInt(const py::dict& obj, const char* key, T fallback, const std::string& where) {
    if (!obj.contains(key) || obj[key].is_none()) {
        return fallback;
    }
    return toInt<T>(obj[key], where + "." + key);
}

// ---------- type_contract -> types, signatures ----------

// {"id": 1, "kind": "Primitive", "base": "Int32", "qualifiers": 0}
// {"id": 2, "kind": "Pointer", "elementTypeId": 1, "qualifiers": 0}
// {"id": 5, "kind": "Array", "elementTypeId": 1, "arrayCount": 10, "sizeBytes": 40}
// arrayCount генератору не нужен: размер массива задаётся sizeBytes.
pdbgen::Type convertType(py::handle value, const std::string& where) {
    const py::dict rec = asDict(value, where);
    pdbgen::Type type;
    type.id = requireInt<std::uint32_t>(rec, "id", where);
    type.kind = toString(requireField(rec, "kind", where), where + ".kind");
    if (type.kind == "Primitive") {
        type.base = toString(requireField(rec, "base", where), where + ".base");
    } else if (rec.contains("base")) {
        type.base = toString(rec["base"], where + ".base");
    }
    type.qualifiers = optionalInt<std::uint16_t>(rec, "qualifiers", 0, where);
    type.elementTypeId = optionalInt<std::uint32_t>(rec, "elementTypeId", 0, where);
    type.sizeBytes = optionalInt<std::uint64_t>(rec, "sizeBytes", 0, where);
    if (rec.contains("name")) type.name = toString(rec["name"], where + ".name");
    if (rec.contains("uniqueName")) type.uniqueName = toString(rec["uniqueName"], where + ".uniqueName");
    if (rec.contains("incomplete")) type.incomplete = toBool(rec["incomplete"], where + ".incomplete");
    if (rec.contains("members")) {
        const auto members = asList(rec["members"], where + ".members");
        if (members.size() > 65535) throw py::value_error(where + ": более 65535 полей");
        std::size_t i = 0;
        for (py::object item : members) {
            const std::string label = where + ".members[" + std::to_string(i++) + "]";
            const auto member = asDict(item, label);
            pdbgen::Member m;
            m.name = toString(requireField(member, "name", label), label + ".name");
            m.typeId = requireInt<std::uint32_t>(member, "typeId", label);
            m.offsetBytes = optionalInt<std::uint64_t>(member, "offsetBytes", 0, label);
            m.bitSize = optionalInt<std::uint8_t>(member, "bitSize", 0, label);
            m.bitOffset = optionalInt<std::uint8_t>(member, "bitOffset", 0, label);
            type.members.push_back(std::move(m));
        }
    }
    if (rec.contains("enumerators")) {
        const auto enumerators = asList(rec["enumerators"], where + ".enumerators");
        if (enumerators.size() > 65535) throw py::value_error(where + ": более 65535 значений enum");
        std::size_t i = 0;
        for (py::object item : enumerators) {
            const std::string label = where + ".enumerators[" + std::to_string(i++) + "]";
            const auto enumerator = asDict(item, label);
            pdbgen::Enumerator e;
            e.name = toString(requireField(enumerator, "name", label), label + ".name");
            e.value = optionalInt<std::int64_t>(enumerator, "value", 0, label);
            type.enumerators.push_back(std::move(e));
        }
    }
    return type;
}

// {"returnTypeId": 1, "argTypeIds": [2, 1], "callingConvention": "NearC", "variadic": False}
pdbgen::Signature convertSignature(py::handle value, const std::string& where) {
    const py::dict rec = asDict(value, where);
    pdbgen::Signature signature;
    signature.returnTypeId = requireInt<std::uint32_t>(rec, "returnTypeId", where);

    const std::string argsWhere = where + ".argTypeIds";
    std::size_t i = 0;
    for (py::object arg : asList(requireField(rec, "argTypeIds", where), argsWhere)) {
        signature.argTypeIds.push_back(toInt<std::uint32_t>(arg, argsWhere + "[" + std::to_string(i++) + "]"));
    }

    if (rec.contains("callingConvention") && !rec["callingConvention"].is_none()) {
        signature.callingConvention = toString(rec["callingConvention"], where + ".callingConvention");
    }
    if (rec.contains("variadic") && !rec["variadic"].is_none()) {
        signature.variadic = toBool(rec["variadic"], where + ".variadic");
    }
    return signature;
}

// ---------- functions_export -> functions, globals ----------

// {"name": "a1", "typeId": 2, "baseRegister": "RSP", "offset": 0}
pdbgen::Local convertLocal(py::handle value, const std::string& where) {
    const py::dict rec = asDict(value, where);
    pdbgen::Local var;
    var.name = toString(requireField(rec, "name", where), where + ".name");
    const std::string named = where + " (\"" + var.name + "\")";
    var.typeId = optionalInt<std::uint32_t>(rec, "typeId", 0, named);
    if (rec.contains("baseRegister") && !rec["baseRegister"].is_none()) {
        var.baseRegister = toString(rec["baseRegister"], named + ".baseRegister");
    }
    var.offset = requireInt<std::int32_t>(rec, "offset", named);
    return var;
}

// {"name": "my_add", "rva": 0x1000, "size": 32, "returnTypeId": 1, "argTypeIds": [1, 1], "signatureIndex": 0,
//  "locals": [...]}
// returnTypeId и argTypeIds дублируют сигнатуру и генератору не нужны: тип берётся по signatureIndex.
pdbgen::Function convertFunction(py::handle value, const std::string& where) {
    const py::dict rec = asDict(value, where);
    pdbgen::Function fn;
    fn.name = toString(requireField(rec, "name", where), where + ".name");
    // Дальше в сообщениях об ошибках показываем имя функции, а не только номер.
    const std::string named = where + " (\"" + fn.name + "\")";
    fn.rva = requireInt<std::uint32_t>(rec, "rva", named);
    fn.size = requireInt<std::uint32_t>(rec, "size", named);
    fn.signatureIndex = optionalInt<std::int32_t>(rec, "signatureIndex", -1, named);
    if (rec.contains("locals") && !rec["locals"].is_none()) {
        const std::string localsWhere = named + ".locals";
        std::size_t i = 0;
        for (py::object var : asList(rec["locals"], localsWhere)) {
            fn.locals.push_back(convertLocal(var, localsWhere + "[" + std::to_string(i++) + "]"));
        }
    }
    return fn;
}

// {"name": "g_counter", "rva": 0x3000, "typeId": 2}
pdbgen::Global convertGlobal(py::handle value, const std::string& where) {
    const py::dict rec = asDict(value, where);
    pdbgen::Global var;
    var.name = toString(requireField(rec, "name", where), where + ".name");
    const std::string named = where + " (\"" + var.name + "\")";
    var.rva = requireInt<std::uint32_t>(rec, "rva", named);
    var.typeId = optionalInt<std::uint32_t>(rec, "typeId", 0, named);
    return var;
}

// ---------- сборка Input ----------

void validateV2Input(const pdbgen::Input& input, const py::dict& typeContract,
                     const py::dict& functionsExport);

pdbgen::Input buildInput(std::string pePath, std::string outPath, py::handle typeContractObj,
                         py::handle functionsExportObj) {
    const py::dict typeContract = asDict(typeContractObj, "type_contract");
    const py::dict functionsExport = asDict(functionsExportObj, "functions_export");

    const long long version = requireInt<long long>(typeContract, "version", "type_contract");
    if (version != 1 && version != kContractVersion) {
        throw py::value_error("type_contract.version = " + std::to_string(version) +
                              ", обёртка поддерживает версии 1 и " + std::to_string(kContractVersion));
    }

    pdbgen::Input input;
    input.pePath = std::move(pePath);
    input.outPath = std::move(outPath);
    input.pointerSize = requireInt<std::uint8_t>(typeContract, "pointerSize", "type_contract");

    std::size_t i = 0;
    for (py::object t : asList(requireField(typeContract, "types", "type_contract"), "type_contract.types")) {
        input.types.push_back(convertType(t, "type_contract.types[" + std::to_string(i++) + "]"));
    }

    // В контракте сигнатуры лежат под ключом "functions"; порядок важен, signatureIndex ссылается на него.
    i = 0;
    for (py::object s :
         asList(requireField(typeContract, "functions", "type_contract"), "type_contract.functions")) {
        input.signatures.push_back(convertSignature(s, "type_contract.functions[" + std::to_string(i++) + "]"));
    }

    i = 0;
    for (py::object f :
         asList(requireField(functionsExport, "functions", "functions_export"), "functions_export.functions")) {
        input.functions.push_back(convertFunction(f, "functions_export.functions[" + std::to_string(i++) + "]"));
    }

    // Глобальные переменные необязательны: старый парсер их не выдавал.
    if (functionsExport.contains("globals") && !functionsExport["globals"].is_none()) {
        i = 0;
        for (py::object g : asList(functionsExport["globals"], "functions_export.globals")) {
            input.globals.push_back(convertGlobal(g, "functions_export.globals[" + std::to_string(i++) + "]"));
        }
    }
    if (version == 2) validateV2Input(input, typeContract, functionsExport);
    return input;
}

// ---------- diagnostics из IDAparser ----------

// [{"where": "my_func: arg 0", "ida_type": "struct Foo", "reason": "struct/union by value"}]
// Нужны только для отчёта, поэтому читаем мягко: чего нет, то пустая строка.
struct ParserDiagnostic {
    std::string where;
    std::string idaType;
    std::string reason;
    bool shown = false;  // уже показано в строке о функции
};

std::vector<ParserDiagnostic> readDiagnostics(py::handle value) {
    std::vector<ParserDiagnostic> result;
    if (value.is_none()) {
        return result;
    }
    for (py::object item : asList(value, "diagnostics")) {
        ParserDiagnostic diag;
        if (py::isinstance<py::dict>(item)) {
            const py::dict rec = py::reinterpret_borrow<py::dict>(item);
            const auto field = [&rec](const char* key) {
                return rec.contains(key) ? std::string(py::str(rec[key])) : std::string();
            };
            diag.where = field("where");
            diag.idaType = field("ida_type");
            diag.reason = field("reason");
        } else {
            diag.reason = py::str(item);
        }
        result.push_back(std::move(diag));
    }
    return result;
}

std::string describeDiagnostic(const ParserDiagnostic& diag) {
    if (diag.idaType.empty() || diag.idaType == "<none>") {
        return diag.reason;
    }
    return diag.reason.empty() ? diag.idaType : diag.idaType + " (" + diag.reason + ")";
}

// ---------- что понимает pdbgen::generate ----------
// Списки повторяют kBases и kConventions из src/pdb_generator.cpp: там они во внутреннем пространстве имён
// и наружу не видны. Если генератор начнёт понимать новые имена, их нужно добавить и сюда,
// иначе обёртка будет заменять их без необходимости.

const char* const kSupportedKinds[] = {"Primitive", "Pointer", "LValueReference", "RValueReference", "Array",
                                      "Struct",    "Union",   "Enum",            "Modified"};

const char* const kSupportedBases[] = {
    "Void",       "Boolean8",    "SignedCharacter", "UnsignedCharacter", "NarrowCharacter", "WideCharacter",
    "SByte",      "Byte",        "Int16Short",      "UInt16Short",       "Int16",           "UInt16",
    "Int32Long",  "UInt32Long",  "Int32",           "UInt32",            "Int64Quad",       "UInt64Quad",
    "Int128Oct",  "UInt128Oct",
    "Int64",      "UInt64",      "Float32",         "Float64",           "Float80",
    "Boolean16",  "Boolean32",   "Boolean64",       "Character8",        "Character16",     "Character32",
    "HResult",
};

const char* const kSupportedConventions[] = {"NearC", "NearPascal", "NearFast", "NearStdCall", "ThisCall"};

// Регистры для переменных функций (parseRegister в pdb_generator.cpp): набор зависит от разрядности exe.
const char* const kRegisters64[] = {"RSP", "RBP"};
const char* const kRegisters32[] = {"ESP", "EBP"};

// Имена, которых генератор не знает, но у которых есть замена того же размера.
// С 22.11 генератор понимает все имена ниже (они есть в kSupportedBases), поэтому замена не срабатывает.
// Таблица оставлена на случай сборки со старой версией pdb_generator.cpp; её можно удалить.
struct BaseSubstitute {
    const char* from;
    const char* to;
};
const BaseSubstitute kBaseSubstitutes[] = {
    {"HResult", "Int32Long"},  // HRESULT это long
    {"Character8", "UnsignedCharacter"},
    {"Character16", "WideCharacter"},  // wchar_t в Windows тоже 16-битный UTF-16
    {"Character32", "UInt32"},
    {"Boolean16", "UInt16"},
    {"Boolean32", "UInt32"},
    {"Boolean64", "UInt64"},
};

template <std::size_t N>
bool isListed(const char* const (&names)[N], const std::string& name) {
    return std::find(std::begin(names), std::end(names), name) != std::end(names);
}

const char* findSubstitute(const std::string& base) {
    for (const BaseSubstitute& entry : kBaseSubstitutes) {
        if (base == entry.from) {
            return entry.to;
        }
    }
    return nullptr;
}

bool isReference(const std::string& kind) {
    return kind == "LValueReference" || kind == "RValueReference";
}

std::string hex(std::uint32_t value) {
    char buffer[16];
    std::snprintf(buffer, sizeof(buffer), "0x%X", value);
    return buffer;
}

// Валидация общего контракта не зависит от возможностей текущего TPI backend.
void validateV2Input(const pdbgen::Input& input, const py::dict& contract, const py::dict& exports) {
    const auto fail = [](const std::string& reason) { throw py::value_error("contract v2: " + reason); };
    if (input.pointerSize != 4 && input.pointerSize != 8) fail("pointerSize должен быть 4 или 8");
    std::unordered_map<std::uint32_t, const pdbgen::Type*> byId;
    for (const auto& t : input.types) {
        if (!t.id || !byId.emplace(t.id, &t).second) fail("нулевой или повторный id " + std::to_string(t.id));
    }
    const auto lookup = [&](std::uint32_t id) -> const pdbgen::Type& {
        auto found = byId.find(id);
        if (!id || found == byId.end()) fail("нет типа id " + std::to_string(id));
        return *found->second;
    };
    const auto udt = [](const std::string& kind) {
        return kind == "Struct" || kind == "Union" || kind == "Enum";
    };
    // Имена v1 берутся из текущей модели TPI; расширенные примитивы парсера
    // распознаются здесь, а неподдерживаемые генератором заменяет adaptInput (с записью в отчёт).
    const std::unordered_map<std::string, std::uint64_t> integerSizes = {
        {"SignedCharacter",1}, {"UnsignedCharacter",1}, {"NarrowCharacter",1}, {"SByte",1}, {"Byte",1},
        {"Int16Short",2}, {"UInt16Short",2}, {"Int16",2}, {"UInt16",2}, {"WideCharacter",2},
        {"Int32Long",4}, {"UInt32Long",4}, {"Int32",4}, {"UInt32",4},
        {"Int64Quad",8}, {"UInt64Quad",8}, {"Int64",8}, {"UInt64",8},
        {"Int128Oct",16}, {"UInt128Oct",16}, {"Character8",1}, {"Character16",2}, {"Character32",4}
    };
    auto primitiveSizes = integerSizes;
    primitiveSizes.insert({{"Void",0}, {"NotTranslated",0}, {"HResult",4}, {"Boolean8",1}, {"Boolean16",2},
        {"Boolean32",4}, {"Boolean64",8}, {"Boolean128",16}, {"Float16",2}, {"Float32",4},
        {"Float48",6}, {"Float64",8}, {"Float80",10}, {"Float128",16}});
    std::set<std::string> names, uniqueNames;
    for (const auto& t : input.types) {
        const auto& k = t.kind;
        const bool indirect = k == "Pointer" || isReference(k);
        const bool hasElement = indirect || k == "Array" || k == "Enum" || k == "Modified";
        if (!isListed(kSupportedKinds, k) && !udt(k) && k != "Modified") fail("неизвестный kind " + k);
        if ((t.qualifiers & ~15u) || ((t.qualifiers & 8) && k != "Pointer")) fail("недопустимые qualifiers");
        if ((udt(k) || isReference(k) || k == "Array") && t.qualifiers) fail("qualifiers должны быть у Modified/элемента");
        if (k == "Modified" && !t.qualifiers) fail("Modified требует qualifiers");
        if (k != "Primitive" && !t.base.empty()) fail("base допустим только у Primitive");
        if (k != "Array" && k != "Struct" && k != "Union" && t.sizeBytes) fail("недопустимое sizeBytes");
        if (hasElement) lookup(t.elementTypeId);
        else if (t.elementTypeId) fail("недопустимый elementTypeId");
        if (!udt(k)) {
            if (!t.name.empty() || !t.uniqueName.empty() || t.incomplete || !t.members.empty() || !t.enumerators.empty())
                fail("поля UDT у " + k);
        } else {
            if (t.name.empty() || !names.insert(t.name).second) fail("пустое или повторное имя UDT: " + t.name);
            if (!t.uniqueName.empty() && !uniqueNames.insert(t.uniqueName).second) fail("повторный uniqueName");
            if (t.members.size() > 65535 || t.enumerators.size() > 65535) fail("более 65535 полей/значений");
            if ((k == "Enum" && !t.members.empty()) || (k != "Enum" && !t.enumerators.empty())) fail("неверный список полей UDT");
            if (t.incomplete && (t.sizeBytes || !t.members.empty() || !t.enumerators.empty())) fail("неверное неполное определение");
            if (k != "Enum" && !t.incomplete && !t.sizeBytes) fail("полный UDT должен иметь ненулевой размер");
        }
        if (k == "Modified" && !udt(lookup(t.elementTypeId).kind)) fail("Modified должен ссылаться на канонический UDT");
        for (const auto& m : t.members) {
            if (m.name.empty()) fail("поле без имени");
            lookup(m.typeId);
        }
        if (k == "Primitive" && !primitiveSizes.count(t.base) && t.base != "NotTranslated") fail("неизвестный base " + t.base);
        if (k == "Enum") {
            const auto& base = lookup(t.elementTypeId);
            const auto size = integerSizes.find(base.base);
            if (base.kind != "Primitive" || size == integerSizes.end()) fail("базовый тип enum должен быть целым Primitive");
            const bool unsign = base.base.front() == 'U' || base.base == "Byte" || base.base == "WideCharacter"
                || base.base == "Character8" || base.base == "Character16" || base.base == "Character32";
            const unsigned bits = static_cast<unsigned>(size->second * 8);
            for (const auto& e : t.enumerators) {
                if (e.name.empty()) fail("значение enum без имени");
                if (unsign) {
                    if (e.value < 0 || (bits < 64 && static_cast<std::uint64_t>(e.value) >= (std::uint64_t{1} << bits)))
                        fail("значение enum вне диапазона базового типа");
                } else if (bits < 64) {
                    const auto limit = std::int64_t{1} << (bits - 1);
                    if (e.value < -limit || e.value >= limit) fail("значение enum вне диапазона базового типа");
                }
            }
        }
    }
    using Size = std::optional<std::uint64_t>;
    std::unordered_map<std::uint32_t, Size> sizes;
    std::set<std::uint32_t> active;
    std::function<Size(std::uint32_t)> sizeOf;
    const auto valueSize = [&](std::uint32_t id) {
        auto size = sizeOf(id);
        if (!size) fail("неполный/неизвестный тип по значению, id " + std::to_string(id));
        return *size;
    };
    sizeOf = [&](std::uint32_t id) -> Size {
        auto cached = sizes.find(id);
        if (cached != sizes.end()) return cached->second;
        const auto& t = lookup(id);
        if (!active.insert(id).second) fail("цикл по значению, id " + std::to_string(id));
        Size size;
        if (t.kind == "Modified") size = sizeOf(t.elementTypeId);
        else if (t.incomplete) size = std::nullopt;
        else if (t.kind == "Primitive") {
            auto found = primitiveSizes.find(t.base);
            if (found != primitiveSizes.end()) size = found->second;
        } else if (t.kind == "Pointer" || isReference(t.kind)) size = input.pointerSize;
        else if (t.kind == "Enum") size = valueSize(t.elementTypeId);
        else if (t.kind == "Array") {
            const auto elementSize = valueSize(t.elementTypeId);
            if (!elementSize || isReference(lookup(t.elementTypeId).kind) || !t.sizeBytes || t.sizeBytes % elementSize)
                fail("недопустимый элемент или размер массива");
            size = t.sizeBytes;
        } else {
            size = t.sizeBytes;
            // Positions avoid offset*8 overflow and work with MSVC (no __int128).
            using Position = std::pair<std::uint64_t, unsigned>;
            std::vector<std::pair<Position, Position>> ranges;
            std::vector<std::pair<std::uint64_t, std::uint64_t>> cells;
            std::uint64_t previous = 0;
            for (const auto& m : t.members) {
                const auto fieldSize = valueSize(m.typeId);
                if (!fieldSize || m.offsetBytes < previous || m.offsetBytes > t.sizeBytes || fieldSize > t.sizeBytes - m.offsetBytes)
                    fail("неверное размещение поля " + t.name + "::" + m.name);
                previous = m.offsetBytes;
                if (t.kind == "Union" && m.offsetBytes) fail("смещение поля union должно быть 0");
                if (m.bitSize) {
                    const auto& base = lookup(m.typeId);
                    if (base.kind != "Primitive" || !integerSizes.count(base.base)
                            || static_cast<unsigned>(m.bitOffset) + m.bitSize > fieldSize * 8)
                        fail("неверное битовое поле");
                } else if (m.bitOffset) fail("bitOffset без bitSize");
                if (t.kind != "Union") {
                    const unsigned endBits = static_cast<unsigned>(m.bitOffset) + m.bitSize;
                    const Position begin = m.bitSize ? Position{m.offsetBytes + m.bitOffset / 8, m.bitOffset % 8} : Position{m.offsetBytes, 0};
                    const Position end = m.bitSize ? Position{m.offsetBytes + endBits / 8, endBits % 8} : Position{m.offsetBytes + fieldSize, 0};
                    ranges.push_back({begin, end});
                    cells.push_back({m.offsetBytes, m.offsetBytes + fieldSize});
                }
            }
            std::sort(ranges.begin(), ranges.end());
            for (std::size_t i = 1; i < ranges.size(); ++i)
                if (ranges[i].first < ranges[i-1].second) fail("пересечение битовых диапазонов/обычных полей");
            std::sort(cells.begin(), cells.end());
            cells.erase(std::unique(cells.begin(), cells.end()), cells.end());
            for (std::size_t i = 1; i < cells.size(); ++i)
                if (cells[i].first < cells[i-1].second) fail("пересечение разных ячеек хранения");
        }
        active.erase(id);
        sizes.emplace(id, size);
        return size;
    };
    for (const auto& t : input.types) sizeOf(t.id);
    for (const auto& sig : input.signatures) {
        valueSize(sig.returnTypeId);
        for (auto id : sig.argTypeIds) valueSize(id);
    }
    for (const auto& fn : input.functions) {
        if (fn.signatureIndex < -1 || (fn.signatureIndex >= 0 && static_cast<std::size_t>(fn.signatureIndex) >= input.signatures.size()))
            fail("signatureIndex вне диапазона");
        for (const auto& local : fn.locals) if (local.typeId) valueSize(local.typeId);
    }
    for (const auto& global : input.globals) if (global.typeId) valueSize(global.typeId);
    // Дублирующие ID функций тоже не должны ссылаться на отсутствующий тип.
    for (py::object item : asList(exports["functions"], "functions_export.functions")) {
        auto fn = asDict(item, "function");
        if (fn.contains("returnTypeId")) valueSize(toInt<std::uint32_t>(fn["returnTypeId"], "function.returnTypeId"));
        if (fn.contains("argTypeIds"))
            for (py::object id : asList(fn["argTypeIds"], "function.argTypeIds")) valueSize(toInt<std::uint32_t>(id, "function.argTypeIds"));
    }
    // arrayCount — расширение экспортёра v1, необязательное для публичного Type.
    for (py::object item : asList(contract["types"], "type_contract.types")) {
        auto rec = asDict(item, "type");
        const auto& t = lookup(requireInt<std::uint32_t>(rec, "id", "type"));
        // Defaults apply to absent fields, not to an explicit Python None.
        for (const char* key : {"qualifiers", "elementTypeId", "sizeBytes"}) {
            if (rec.contains(key) && rec[key].is_none()) throw py::type_error(std::string("type.") + key + ": None недопустим");
        }
        if (rec.contains("members")) {
            for (py::object item : asList(rec["members"], "type.members")) {
                auto field = asDict(item, "member");
                for (const char* key : {"offsetBytes", "bitSize", "bitOffset"}) {
                    if (field.contains(key) && field[key].is_none()) throw py::type_error(std::string("member.") + key + ": None недопустим");
                }
            }
        }
        if (rec.contains("enumerators")) {
            for (py::object item : asList(rec["enumerators"], "type.enumerators")) {
                auto field = asDict(item, "enumerator");
                if (field.contains("value") && field["value"].is_none()) throw py::type_error("enumerator.value: None недопустим");
            }
        }
        if (t.kind == "Array" && rec.contains("arrayCount")) {
            const auto count = toInt<std::uint64_t>(rec["arrayCount"], "type.arrayCount");
            if (!count || t.sizeBytes / valueSize(t.elementTypeId) != count) fail("arrayCount не соответствует sizeBytes");
        }
    }
}

// ---------- исправление Input под генератор ----------

struct ConversionReport {
    std::vector<std::string> untypedFunctions;  // функции, записанные без типа
    std::vector<std::string> untypedVariables;  // переменные, записанные без типа
    std::vector<std::string> droppedFunctions;  // функции, которые не попали в PDB
    std::vector<std::string> droppedVariables;  // переменные, которые не попали в PDB
    std::vector<std::string> lostTypes;         // типы, которые не удалось выразить
    std::vector<std::string> replacedTypes;     // заменены типом того же размера
    std::vector<std::string> conventions;       // соглашения о вызове, заменённые на NearC
    std::vector<std::string> parserMessages;    // прочие сообщения IDAparser
    std::size_t functionCount = 0;
    std::size_t variableCount = 0;

    bool empty() const {
        return untypedFunctions.empty() && untypedVariables.empty() && droppedFunctions.empty() &&
               droppedVariables.empty() &&
               lostTypes.empty() && replacedTypes.empty() && conventions.empty() && parserMessages.empty();
    }
};

// Меняет input так, чтобы генератор его принял, и записывает в report всё, что пришлось поменять.
// Ошибки, не связанные с неизвестными именами (нет id, цикл и т.п.), не трогает: их покажет генератор.
// sections — секции exe (pdbgen::readSectionRanges): функции и глобальные переменные вне них убираются.
void adaptInput(pdbgen::Input& input, const std::vector<pdbgen::SectionRange>& sections,
                std::vector<ParserDiagnostic>& diagnostics, ConversionReport& report) {
    report.functionCount = input.functions.size();

    // 0. Адреса вне секций exe (например, в заголовке PE): генератор на них бросает исключение
    //    и не строит PDB совсем. Убираем такие записи и пишем о них в отчёт.
    //    Сравнение то же, что в rvaToSectionOffset (section_lookup.hpp).
    const auto insideSections = [&](std::uint32_t rva) {
        for (const pdbgen::SectionRange& section : sections) {
            if (rva >= section.rva && rva - section.rva < section.size) {
                return true;
            }
        }
        return false;
    };
    {
        std::vector<pdbgen::Function> keptFunctions;
        keptFunctions.reserve(input.functions.size());
        for (pdbgen::Function& fn : input.functions) {
            if (insideSections(fn.rva)) {
                keptFunctions.push_back(std::move(fn));
                continue;
            }
            report.variableCount += fn.locals.size();
            report.droppedFunctions.push_back(fn.name + " (rva " + hex(fn.rva) + "): адрес вне секций exe" +
                                              (fn.locals.empty() ? std::string()
                                                                 : ", вместе с ней переменных: " +
                                                                       std::to_string(fn.locals.size())));
        }
        input.functions = std::move(keptFunctions);
    }
    std::vector<pdbgen::Type>& types = input.types;

    std::unordered_map<std::uint32_t, std::size_t> byId;
    for (std::size_t i = 0; i < types.size(); ++i) {
        byId.emplace(types[i].id, i);  // повтор id оставляем генератору
    }

    // 1. Неизвестные kind и base. lost[i] не пусто: тип невыразим, там его описание для отчёта.
    std::vector<std::string> lost(types.size());
    for (std::size_t i = 0; i < types.size(); ++i) {
        pdbgen::Type& t = types[i];
        if (!isListed(kSupportedKinds, t.kind)) {
            lost[i] = "неизвестный kind \"" + t.kind + "\"";
        } else if (t.kind == "Enum" && t.incomplete) {
            // TPI (tpi_stream.cpp) требует у enum полное определение. Указатель на такой enum станет void*.
            lost[i] = "неполный enum \"" + t.name + "\" (TPI не принимает enum без определения)";
        } else if (t.kind == "Primitive" && !isListed(kSupportedBases, t.base)) {
            if (const char* substitute = findSubstitute(t.base)) {
                report.replacedTypes.push_back("id " + std::to_string(t.id) + ": " + t.base + " -> " + substitute);
                t.base = substitute;
            } else {
                lost[i] = "Primitive \"" + t.base + "\"";
            }
        }
    }

    const auto isLost = [&](std::uint32_t id) {
        const auto it = byId.find(id);
        return it != byId.end() && !lost[it->second].empty();
    };

    // 2. Массив из невыразимого типа тоже невыразим: void[N] генератор не принимает.
    //    Так же Modified (const/volatile) над невыразимым типом: Modified обязан ссылаться на Struct/Union/Enum.
    //    Цепочки короткие, поэтому просто повторяем, пока что-то меняется.
    for (bool changed = true; changed;) {
        changed = false;
        for (std::size_t i = 0; i < types.size(); ++i) {
            const std::string& kind = types[i].kind;
            if (lost[i].empty() && (kind == "Array" || kind == "Modified") && isLost(types[i].elementTypeId)) {
                lost[i] = kind + " из id " + std::to_string(types[i].elementTypeId);
                changed = true;
            }
        }
    }

    // 3. Невыразимые типы становятся void. Указатель на них сам станет void*, а ссылку (void& генератор
    //    не принимает) превращаем в указатель. Сначала решаем по старым данным, потом меняем.
    std::vector<char> referenceToLost(types.size(), 0);
    for (std::size_t i = 0; i < types.size(); ++i) {
        referenceToLost[i] = lost[i].empty() && isReference(types[i].kind) && isLost(types[i].elementTypeId);
    }
    for (std::size_t i = 0; i < types.size(); ++i) {
        pdbgen::Type& t = types[i];
        if (!lost[i].empty()) {
            report.lostTypes.push_back("id " + std::to_string(t.id) + ": " + lost[i] + " -> void");
            t.kind = "Primitive";
            t.base = "Void";
            t.qualifiers = 0;
            t.elementTypeId = 0;
            t.sizeBytes = 0;
            // Поля v2 у void должны быть пустыми (checkTypes), а неполный enum их имел.
            t.name.clear();
            t.uniqueName.clear();
            t.incomplete = false;
            t.members.clear();
            t.enumerators.clear();
        } else if (referenceToLost[i]) {
            report.lostTypes.push_back("id " + std::to_string(t.id) + ": " + t.kind + " на id " +
                                       std::to_string(t.elementTypeId) + " -> void*");
            t.kind = "Pointer";
            t.qualifiers = 0;
        }
    }

    // 4. Сигнатуры. Невыразимый тип по значению (void-аргумент генератор не принимает, а void-возврат
    //    был бы враньём) -> сигнатуру убираем, её функции пойдут без типа.
    //    lostPositions[s]: -1 значит возврат, k значит аргумент k.
    const std::size_t signatureCount = input.signatures.size();
    std::vector<std::vector<int>> lostPositions(signatureCount);
    std::vector<std::size_t> usage(signatureCount, 0);
    for (const pdbgen::Function& fn : input.functions) {
        if (fn.signatureIndex >= 0 && static_cast<std::size_t>(fn.signatureIndex) < signatureCount) {
            ++usage[static_cast<std::size_t>(fn.signatureIndex)];
        }
    }

    std::vector<std::int32_t> newIndex(signatureCount, -1);
    std::vector<pdbgen::Signature> kept;
    kept.reserve(signatureCount);
    for (std::size_t s = 0; s < signatureCount; ++s) {
        pdbgen::Signature& sig = input.signatures[s];
        if (isLost(sig.returnTypeId)) {
            lostPositions[s].push_back(-1);
        }
        for (std::size_t k = 0; k < sig.argTypeIds.size(); ++k) {
            if (isLost(sig.argTypeIds[k])) {
                lostPositions[s].push_back(static_cast<int>(k));
            }
        }
        if (!lostPositions[s].empty()) {
            continue;
        }
        if (!isListed(kSupportedConventions, sig.callingConvention)) {
            report.conventions.push_back("сигнатура " + std::to_string(s) + ": \"" + sig.callingConvention +
                                         "\" -> NearC (функций: " + std::to_string(usage[s]) + ")");
            sig.callingConvention = "NearC";
        }
        newIndex[s] = static_cast<std::int32_t>(kept.size());
        kept.push_back(std::move(sig));
    }
    input.signatures = std::move(kept);

    // Ищет сообщение парсера для этого места функции, чтобы показать исходный тип IDA.
    std::unordered_map<std::string, std::size_t> noteByWhere;
    for (std::size_t i = 0; i < diagnostics.size(); ++i) {
        noteByWhere.emplace(diagnostics[i].where, i);  // при повторах берём первое
    }
    const auto parserNote = [&](const std::string& where) -> ParserDiagnostic* {
        const auto it = noteByWhere.find(where);
        return it == noteByWhere.end() ? nullptr : &diagnostics[it->second];
    };

    // 5. Функции: перенумеровываем сигнатуры, у убранных ставим -1 и пишем в отчёт почему.
    //    Индекс вне диапазона не трогаем, о нём сообщит генератор.
    const std::int32_t oldCount = static_cast<std::int32_t>(signatureCount);
    for (pdbgen::Function& fn : input.functions) {
        if (fn.signatureIndex < 0 || fn.signatureIndex >= oldCount) {
            continue;
        }
        const std::size_t s = static_cast<std::size_t>(fn.signatureIndex);
        fn.signatureIndex = newIndex[s];
        if (newIndex[s] >= 0) {
            continue;
        }
        std::string line = fn.name + " (rva " + hex(fn.rva) + "):";
        bool first = true;
        for (int position : lostPositions[s]) {
            std::string label;
            ParserDiagnostic* note = nullptr;
            if (position < 0) {
                // Если у функции вообще нет прототипа, парсер пишет "<имя>: prototype".
                if ((note = parserNote(fn.name + ": prototype")) != nullptr) {
                    label = "прототип";
                } else {
                    label = "возврат";
                    note = parserNote(fn.name + ": return");
                }
            } else {
                label = "аргумент " + std::to_string(position);
                note = parserNote(fn.name + ": arg " + std::to_string(position));
            }
            std::string detail;
            if (note != nullptr) {
                note->shown = true;
                detail = describeDiagnostic(*note);
            } else {
                detail = "тип не удалось выразить";
            }
            line += (first ? " " : "; ") + label + ": " + detail;
            first = false;
        }
        report.untypedFunctions.push_back(std::move(line));
    }

    // 6. Переменные. Невыразимый тип (он теперь void) -> typeId 0, то есть "тип неизвестен":
    //    переменная типа void была бы враньём. Регистр, которого генератор не знает, -> переменную
    //    пропускаем: без него место переменной не описать.
    const auto describeVariable = [&](const std::string& where) {
        ParserDiagnostic* note = parserNote(where);
        if (note == nullptr) {
            return std::string("тип не удалось выразить");
        }
        note->shown = true;
        return describeDiagnostic(*note);
    };
    const bool is64 = input.pointerSize == 8;
    for (pdbgen::Function& fn : input.functions) {
        std::vector<pdbgen::Local> keptLocals;
        keptLocals.reserve(fn.locals.size());
        for (pdbgen::Local& var : fn.locals) {
            ++report.variableCount;
            const std::string label = fn.name + ": " + var.name + " [" + var.baseRegister +
                                      (var.offset < 0 ? "" : "+") + std::to_string(var.offset) + "]";
            const bool registerKnown =
                is64 ? isListed(kRegisters64, var.baseRegister) : isListed(kRegisters32, var.baseRegister);
            if (!registerKnown) {
                report.droppedVariables.push_back(label + ": регистр \"" + var.baseRegister +
                                                  "\" не подходит для pointerSize " +
                                                  std::to_string(input.pointerSize));
                continue;
            }
            // Ниже RSP/ESP после пролога переменных быть не может: это место в любой момент затирает
            // прерывание. Так бывает в обработчиках прерываний, входе системного вызова и т.п., где стек
            // устроен не как у обычной функции и Hex-Rays с IDA расходятся в размере фрейма.
            if ((var.baseRegister == "RSP" || var.baseRegister == "ESP") && var.offset < 0) {
                report.droppedVariables.push_back(label + ": смещение ниже " + var.baseRegister +
                                                  " после пролога (стек функции устроен нестандартно)");
                continue;
            }
            if (isLost(var.typeId)) {
                report.untypedVariables.push_back(label + ": " + describeVariable(fn.name + ": local " + var.name));
                var.typeId = 0;
            }
            keptLocals.push_back(std::move(var));
        }
        fn.locals = std::move(keptLocals);
    }
    std::vector<pdbgen::Global> keptGlobals;
    keptGlobals.reserve(input.globals.size());
    for (pdbgen::Global& var : input.globals) {
        ++report.variableCount;
        if (!insideSections(var.rva)) {
            report.droppedVariables.push_back("глобальная " + var.name + " (rva " + hex(var.rva) +
                                              "): адрес вне секций exe");
            continue;
        }
        if (isLost(var.typeId)) {
            report.untypedVariables.push_back("глобальная " + var.name + " (rva " + hex(var.rva) +
                                              "): " + describeVariable("global " + var.name));
            var.typeId = 0;
        }
        keptGlobals.push_back(std::move(var));
    }
    input.globals = std::move(keptGlobals);

    // 7. Остальные сообщения парсера (указатели на структуры, неизвестные соглашения о вызове и т.п.).
    for (const ParserDiagnostic& diag : diagnostics) {
        if (!diag.shown) {
            report.parserMessages.push_back((diag.where.empty() ? "" : diag.where + ": ") + describeDiagnostic(diag));
        }
    }
}

// ---------- отчёт ----------

std::string summaryLine(const ConversionReport& report) {
    std::vector<std::string> parts;
    if (!report.untypedFunctions.empty()) {
        parts.push_back("функций без типа " + std::to_string(report.untypedFunctions.size()) + " из " +
                        std::to_string(report.functionCount));
    }
    if (!report.untypedVariables.empty()) {
        parts.push_back("переменных без типа " + std::to_string(report.untypedVariables.size()) + " из " +
                        std::to_string(report.variableCount));
    }
    if (!report.droppedFunctions.empty()) {
        parts.push_back("функций пропущено " + std::to_string(report.droppedFunctions.size()));
    }
    if (!report.droppedVariables.empty()) {
        parts.push_back("переменных пропущено " + std::to_string(report.droppedVariables.size()));
    }
    if (!report.lostTypes.empty()) {
        parts.push_back("типов не выражено " + std::to_string(report.lostTypes.size()));
    }
    if (!report.replacedTypes.empty()) {
        parts.push_back("типов заменено " + std::to_string(report.replacedTypes.size()));
    }
    if (!report.conventions.empty()) {
        parts.push_back("соглашений о вызове заменено " + std::to_string(report.conventions.size()));
    }
    if (!report.parserMessages.empty()) {
        parts.push_back("прочих сообщений IDAparser " + std::to_string(report.parserMessages.size()));
    }
    std::string line;
    for (const std::string& part : parts) {
        line += (line.empty() ? "" : "; ") + part;
    }
    return line;
}

struct ReportSection {
    const char* title;
    const std::vector<std::string>* lines;
};

std::vector<ReportSection> reportSections(const ConversionReport& report) {
    return {
        {"Функции записаны без типа (в сигнатуре по значению стоит тип, который не удалось выразить):",
         &report.untypedFunctions},
        {"Переменные записаны без типа:", &report.untypedVariables},
        {"Функции не попали в PDB:", &report.droppedFunctions},
        {"Переменные не попали в PDB:", &report.droppedVariables},
        {"Типы, которые не удалось выразить (указатели на них стали void*):", &report.lostTypes},
        {"Типы заменены типом того же размера:", &report.replacedTypes},
        {"Соглашения о вызове, которых генератор не знает:", &report.conventions},
        {"Прочие сообщения IDAparser:", &report.parserMessages},
    };
}

std::string reportText(const pdbgen::Input& input, const ConversionReport& report, const std::string& result) {
    std::string text = "Отчёт pdbgen: что не удалось преобразовать без потерь\n";
    text += "exe: " + input.pePath + "\n";
    text += "pdb: " + input.outPath + "\n";
    text += "Результат: " + result + "\n";
    text += "Итого: " + summaryLine(report) + "\n";
    for (const ReportSection& section : reportSections(report)) {
        if (section.lines->empty()) {
            continue;
        }
        text += "\n" + std::string(section.title) + "\n";
        for (const std::string& line : *section.lines) {
            text += "  " + line + "\n";
        }
    }
    return text;
}

void say(const std::string& line) {
    py::print("[pdbgen] " + line, py::arg("flush") = true);
}

// Пишет отчёт в файл (через Python, чтобы пути с русскими буквами работали и в Windows) и сводку в терминал.
// Сбой записи отчёта не должен прятать результат генерации, поэтому о нём только сообщаем.
void publishReport(const pdbgen::Input& input, const ConversionReport& report, const std::string& reportPath,
                   const std::string& result) {
    say("преобразовано не всё: " + summaryLine(report));
    std::size_t shown = 0;
    std::size_t total = 0;
    for (const ReportSection& section : reportSections(report)) {
        for (const std::string& line : *section.lines) {
            if (shown < kTerminalLines) {
                say("  " + line);
                ++shown;
            }
            ++total;
        }
    }
    if (total > shown) {
        say("  ... и ещё " + std::to_string(total - shown) + ", см. отчёт");
    }
    try {
        py::module_::import("pathlib")
            .attr("Path")(reportPath)
            .attr("write_text")(reportText(input, report, result), py::arg("encoding") = "utf-8");
        say("отчёт: " + reportPath);
    } catch (const py::error_already_set& error) {
        say("не удалось записать отчёт " + reportPath + ": " + error.what());
    }
}

py::object generateFromPython(std::string pePath, std::string outPath, py::handle typeContract,
                              py::handle functionsExport, py::handle diagnosticsObj, py::handle reportPathObj) {
    if (pePath.find('\0') != std::string::npos || outPath.find('\0') != std::string::npos) {
        throw py::value_error("pe_path/out_path содержит NUL");
    }
    pdbgen::Input input = buildInput(std::move(pePath), std::move(outPath), typeContract, functionsExport);
    std::vector<ParserDiagnostic> diagnostics = readDiagnostics(diagnosticsObj);
    const std::string reportPath =
        reportPathObj.is_none() ? input.outPath + ".report.txt" : toString(reportPathObj, "report_path");

    // Секции читаем до генерации: без них не понять, какие адреса generate() отвергнет.
    // Ошибку чтения exe (нет файла, не PE) отдаём наружу так же, как ошибку generate().
    std::vector<pdbgen::SectionRange> sections;
    {
        py::gil_scoped_release release;
        sections = pdbgen::readSectionRanges(input.pePath);
    }

    ConversionReport report;
    adaptInput(input, sections, diagnostics, report);

    try {
        // Python-объекты больше не нужны: отпускаем GIL на время генерации.
        py::gil_scoped_release release;
        pdbgen::generate(input);
    } catch (const std::exception& error) {
        // Сюда попадаем уже с GIL. Отчёт пригодится и тогда, когда PDB не создан,
        // но наружу должна уйти исходная ошибка, а не сбой печати отчёта.
        if (!report.empty()) {
            try {
                say(std::string("PDB не создан: ") + error.what());
                publishReport(input, report, reportPath, std::string("PDB не создан: ") + error.what());
            } catch (...) {
            }
        }
        throw;
    }

    if (report.empty()) {
        say("PDB записан: " + input.outPath + " (всё преобразовано без потерь)");
        return py::none();
    }
    say("PDB записан: " + input.outPath);
    publishReport(input, report, reportPath, "PDB записан");
    return py::str(reportPath);
}

}  // namespace

PYBIND11_MODULE(pdbgen_py, m) {
    m.doc() = "Генерация PDB по данным IDAparser (обёртка над pdbgen::generate)";
    m.attr("CONTRACT_VERSION") = kContractVersion;

    m.def("generate", &generateFromPython, py::arg("pe_path"), py::arg("out_path"), py::arg("type_contract"),
          py::arg("functions_export"), py::arg("diagnostics") = py::none(), py::arg("report_path") = py::none(),
          R"doc(Строит PDB для pe_path и записывает его в out_path.

type_contract, functions_export, diagnostics: то, что возвращает collect() из IDAparser/main.py,
поэтому можно вызвать generate(pe_path, out_path, *collect()). diagnostics необязательны, они нужны
только для отчёта (показывают исходный тип IDA).

Принимает контракты v1 и v2. Все поля UDT/Modified читаются, проверяются и передаются генератору.
Неполный enum и неподдерживаемые типы заменяются (см. начало python_bindings.cpp), всё это пишется в отчёт.
Если что-то пришлось заменить, сводка печатается в терминал, а полный отчёт пишется в report_path
(по умолчанию out_path + ".report.txt"). Возвращает путь к отчёту или None, если всё преобразовано без потерь.

TypeError / ValueError: данные не в формате контракта.
RuntimeError: ошибка генератора (функция вне секций exe, нет файла и т.д.).)doc");
}
