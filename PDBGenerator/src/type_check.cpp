// Проверка типов по контракту v2. Правила: contract_v2_updated.md, разделы 2, 5 и 6.
#include "type_check.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <stdexcept>
#include <string>
#include <tuple>
#include <unordered_map>
#include <vector>

namespace pdbgen {
namespace {

constexpr std::uint16_t kConst = 1;
constexpr std::uint16_t kVolatile = 2;
constexpr std::uint16_t kUnaligned = 4;
constexpr std::uint16_t kRestrict = 8;
constexpr std::uint16_t kAllQualifiers = kConst | kVolatile | kUnaligned | kRestrict;

// В записи LF_STRUCTURE число полей хранится в 16 битах, поэтому больше 65535 нельзя.
constexpr std::size_t kMaxListSize = 65535;

enum class Kind { Primitive, Pointer, LValueReference, RValueReference, Array, Struct, Union, Enum, Modified };

struct NamedKind {
    const char* name;
    Kind kind;
};

const NamedKind kKinds[] = {
    {"Primitive", Kind::Primitive},
    {"Pointer", Kind::Pointer},
    {"LValueReference", Kind::LValueReference},
    {"RValueReference", Kind::RValueReference},
    {"Array", Kind::Array},
    {"Struct", Kind::Struct},
    {"Union", Kind::Union},
    {"Enum", Kind::Enum},
    {"Modified", Kind::Modified},
};

// Размеры и «целость» примитивов. Имена те же, что в kBases (pdb_generator.cpp): новый примитив
// нужно добавлять в оба списка. Целыми считаются символы и числа, но не bool, float, void и HResult.
struct PrimitiveInfo {
    const char* name;
    std::uint8_t size;
    bool isInteger;
};

const PrimitiveInfo kPrimitives[] = {
    {"Void", 0, false},
    {"Boolean8", 1, false},
    {"SignedCharacter", 1, true},
    {"UnsignedCharacter", 1, true},
    {"NarrowCharacter", 1, true},
    {"WideCharacter", 2, true},
    {"SByte", 1, true},
    {"Byte", 1, true},
    {"Int16Short", 2, true},
    {"UInt16Short", 2, true},
    {"Int16", 2, true},
    {"UInt16", 2, true},
    {"Int32Long", 4, true},
    {"UInt32Long", 4, true},
    {"Int32", 4, true},
    {"UInt32", 4, true},
    {"Int64Quad", 8, true},
    {"UInt64Quad", 8, true},
    // 128-битные целые (__int128, регистры xmm). Целыми не помечены: базой enum они быть не могут.
    {"Int128Oct", 16, false},
    {"UInt128Oct", 16, false},
    {"Int64", 8, true},
    {"UInt64", 8, true},
    {"Float32", 4, false},
    {"Float64", 8, false},
    {"Float80", 10, false},
    {"Boolean16", 2, false},
    {"Boolean32", 4, false},
    {"Boolean64", 8, false},
    {"Character8", 1, true},
    {"Character16", 2, true},
    {"Character32", 4, true},
    {"HResult", 4, false},
};

const PrimitiveInfo* findPrimitive(const std::string& name) {
    for (const PrimitiveInfo& info : kPrimitives) {
        if (name == info.name) {
            return &info;
        }
    }
    return nullptr;
}

bool hasNul(const std::string& text) {
    return text.find('\0') != std::string::npos;
}

// Размер типа при использовании по значению. known = false у неполного типа: его размер неизвестен.
struct Size {
    std::uint64_t bytes = 0;
    bool known = true;
};

class Checker {
public:
    explicit Checker(const Input& input) : input_(input) {}

    void run() {
        // Проход 1. Форма каждого типа: kind, qualifiers, какие поля заполнены, имена.
        for (const Type& t : input_.types) {
            checkShape(t);
        }
        // Проход 2. Ссылки между типами, размеры, поля, циклы по значению.
        for (const Type& t : input_.types) {
            sizeOf(t.id);
        }
        // Проход 3. Неполные типы нельзя использовать по значению в сигнатурах и переменных.
        checkUses();
    }

private:
    const Input& input_;
    std::unordered_map<std::uint32_t, const Type*> byId_;
    std::unordered_map<std::uint32_t, Kind> kindOf_;
    std::unordered_map<std::string, std::uint32_t> names_;        // имя -> id типа
    std::unordered_map<std::string, std::uint32_t> uniqueNames_;  // uniqueName -> id типа
    std::unordered_map<std::uint32_t, Size> sizes_;               // уже посчитанные размеры
    std::vector<std::uint32_t> active_;                           // типы, размер которых считается сейчас

    // ---------- вспомогательное ----------

    static std::string describe(const Type& t) {
        std::string text = "тип id=" + std::to_string(t.id) + " (" + t.kind;
        if (!t.name.empty()) {
            text += " \"" + t.name + "\"";
        }
        return text + ")";
    }

    [[noreturn]] static void fail(const std::string& who, const std::string& message) {
        throw std::runtime_error("pdbgen: " + who + ": " + message);
    }

    const Type& lookup(std::uint32_t id, const std::string& who, const std::string& what) const {
        auto found = byId_.find(id);
        if (found == byId_.end()) {
            fail(who, what + " = " + std::to_string(id) + ", такого id нет в types");
        }
        return *found->second;
    }

    static Kind kindOfName(const std::string& name, bool& ok) {
        for (const NamedKind& entry : kKinds) {
            if (name == entry.name) {
                ok = true;
                return entry.kind;
            }
        }
        ok = false;
        return Kind::Primitive;
    }

    // ---------- проход 1: форма типа ----------

    void checkShape(const Type& t) {
        const std::string who = "тип id=" + std::to_string(t.id) + " (" + t.kind + ")";
        if (t.id == 0) {
            fail(who, "id не может быть 0");
        }
        bool known = false;
        const Kind kind = kindOfName(t.kind, known);
        if (!known) {
            fail(who, "неизвестный kind (допустимы Primitive, Pointer, LValueReference, RValueReference, "
                      "Array, Struct, Union, Enum, Modified)");
        }
        if (!byId_.emplace(t.id, &t).second) {
            fail(who, "id повторяется, он должен быть уникальным среди всех типов");
        }
        kindOf_[t.id] = kind;

        checkQualifiers(t, kind, who);

        const bool isUdt = kind == Kind::Struct || kind == Kind::Union || kind == Kind::Enum;
        if (!isUdt) {
            if (!t.name.empty() || !t.uniqueName.empty()) {
                fail(who, "name и uniqueName задаются только у Struct, Union и Enum");
            }
            if (t.incomplete) {
                fail(who, "incomplete допустим только у Struct, Union и Enum");
            }
            if (!t.members.empty() || !t.enumerators.empty()) {
                fail(who, "members и enumerators допустимы только у Struct, Union и Enum");
            }
        }
        if (kind != Kind::Primitive && !t.base.empty()) {
            fail(who, "base задаётся только у Primitive");
        }

        switch (kind) {
            case Kind::Primitive:
                if (findPrimitive(t.base) == nullptr) {
                    fail(who, "неизвестное имя примитивного типа (base): \"" + t.base + "\"");
                }
                if (t.elementTypeId != 0 || t.sizeBytes != 0) {
                    fail(who, "у Primitive elementTypeId и sizeBytes должны быть 0");
                }
                break;
            case Kind::Pointer:
            case Kind::LValueReference:
            case Kind::RValueReference:
                if (t.elementTypeId == 0) {
                    fail(who, "не задан elementTypeId (на что указывает)");
                }
                if (t.sizeBytes != 0) {
                    fail(who, "sizeBytes у указателя и ссылки должен быть 0");
                }
                break;
            case Kind::Array:
                if (t.elementTypeId == 0) {
                    fail(who, "не задан elementTypeId (тип элемента)");
                }
                if (t.sizeBytes == 0) {
                    fail(who, "у массива sizeBytes (полный размер в байтах) должен быть больше 0");
                }
                break;
            case Kind::Struct:
            case Kind::Union:
                checkUdtNames(t, who);
                if (t.elementTypeId != 0) {
                    fail(who, "elementTypeId у Struct и Union должен быть 0");
                }
                if (!t.enumerators.empty()) {
                    fail(who, "enumerators у Struct и Union должен быть пустым");
                }
                if (t.incomplete) {
                    if (!t.members.empty() || t.sizeBytes != 0) {
                        fail(who, "у incomplete типа members пустой и sizeBytes = 0");
                    }
                } else if (t.sizeBytes == 0) {
                    fail(who, "у полного типа sizeBytes должен быть больше 0 (если размер неизвестен, "
                              "тип надо передавать как incomplete)");
                }
                if (t.members.size() > kMaxListSize) {
                    fail(who, "больше 65535 полей: так много не помещается в одну запись TPI");
                }
                break;
            case Kind::Enum:
                checkUdtNames(t, who);
                if (t.elementTypeId == 0) {
                    fail(who, "не задан elementTypeId (базовый целый тип)");
                }
                if (t.sizeBytes != 0) {
                    fail(who, "у Enum sizeBytes не задаётся, размер берётся из базового типа");
                }
                if (!t.members.empty()) {
                    fail(who, "members у Enum должен быть пустым");
                }
                if (t.enumerators.size() > kMaxListSize) {
                    fail(who, "больше 65535 значений: так много не помещается в одну запись TPI");
                }
                break;
            case Kind::Modified:
                if (t.elementTypeId == 0) {
                    fail(who, "не задан elementTypeId (какой Struct, Union или Enum квалифицируется)");
                }
                if (t.sizeBytes != 0) {
                    fail(who, "sizeBytes у Modified должен быть 0");
                }
                break;
        }
    }

    static void checkQualifiers(const Type& t, Kind kind, const std::string& who) {
        if ((t.qualifiers & ~kAllQualifiers) != 0) {
            fail(who, "в qualifiers есть неизвестные биты (допустимы 1 const, 2 volatile, 4 unaligned, 8 restrict)");
        }
        const bool restrictSet = (t.qualifiers & kRestrict) != 0;
        switch (kind) {
            case Kind::Pointer:
                break;
            case Kind::Primitive:
                if (restrictSet) {
                    fail(who, "restrict разрешён только у Pointer");
                }
                break;
            case Kind::Modified:
                if (t.qualifiers == 0) {
                    fail(who, "у Modified qualifiers не может быть 0, иначе он ничего не квалифицирует");
                }
                if (restrictSet) {
                    fail(who, "restrict разрешён только у Pointer");
                }
                break;
            case Kind::Struct:
            case Kind::Union:
            case Kind::Enum:
                if (t.qualifiers != 0) {
                    fail(who, "у Struct, Union и Enum qualifiers должен быть 0: "
                              "const и volatile выражаются отдельной записью Modified");
                }
                break;
            default:  // ссылки и Array
                if (t.qualifiers != 0) {
                    fail(who, "у ссылки и массива qualifiers должен быть 0 (квалификаторы массива задаются "
                              "у элемента, ссылки — у типа, на который она ссылается)");
                }
                break;
        }
    }

    void checkUdtNames(const Type& t, const std::string& who) {
        if (t.name.empty()) {
            fail(who, "у Struct, Union и Enum name обязателен (для анонимных парсер придумывает __anon_<id>)");
        }
        if (hasNul(t.name)) {
            fail(who, "name содержит символ NUL");
        }
        auto first = names_.emplace(t.name, t.id);
        if (!first.second) {
            fail(who, "имя \"" + t.name + "\" уже занято типом id=" + std::to_string(first.first->second) +
                          ": WinDbg связывает объявление с определением по имени");
        }
        if (!t.uniqueName.empty()) {
            if (hasNul(t.uniqueName)) {
                fail(who, "uniqueName содержит символ NUL");
            }
            auto firstUnique = uniqueNames_.emplace(t.uniqueName, t.id);
            if (!firstUnique.second) {
                fail(who, "uniqueName \"" + t.uniqueName + "\" уже занят типом id=" +
                              std::to_string(firstUnique.first->second));
            }
        }
    }

    // ---------- проход 2: размеры, поля, циклы ----------

    // Размер типа по значению. Заодно проверяет всё, что относится к содержимому типа.
    Size sizeOf(std::uint32_t id) {
        auto cached = sizes_.find(id);
        if (cached != sizes_.end()) {
            return cached->second;
        }
        const Type& t = *byId_.at(id);
        const std::string who = describe(t);
        if (std::find(active_.begin(), active_.end(), id) != active_.end()) {
            fail(who, "тип содержит сам себя по значению, без указателя или ссылки: такого типа не существует");
        }
        active_.push_back(id);

        Size size;
        switch (kindOfName(t.kind)) {
            case Kind::Primitive:
                size.bytes = findPrimitive(t.base)->size;
                break;
            case Kind::Pointer:
            case Kind::LValueReference:
            case Kind::RValueReference:
                // Цель только проверяем на существование. Вглубь не идём: указатель разрывает цикл.
                lookup(t.elementTypeId, who, "elementTypeId");
                size.bytes = input_.pointerSize;
                break;
            case Kind::Array:
                size = sizeOfArray(t, who);
                break;
            case Kind::Struct:
            case Kind::Union:
                size = sizeOfAggregate(t, who);
                break;
            case Kind::Enum:
                size = sizeOfEnum(t, who);
                break;
            case Kind::Modified:
                size = sizeOfModified(t, who);
                break;
        }

        active_.pop_back();
        sizes_[id] = size;
        return size;
    }

    static Kind kindOfName(const std::string& name) {
        bool ok = false;
        return kindOfName(name, ok);
    }

    Size sizeOfArray(const Type& t, const std::string& who) {
        const Type& element = lookup(t.elementTypeId, who, "elementTypeId");
        const Kind elementKind = kindOf_.at(element.id);
        if (elementKind == Kind::LValueReference || elementKind == Kind::RValueReference) {
            fail(who, "массив ссылок недопустим");
        }
        const Size elementSize = sizeOf(element.id);
        if (!elementSize.known) {
            fail(who, "элемент массива — неполный тип (" + describe(element) + "), по значению его использовать нельзя");
        }
        if (elementSize.bytes == 0) {
            fail(who, "элемент массива имеет нулевой размер (void?)");
        }
        if (t.sizeBytes % elementSize.bytes != 0) {
            fail(who, "sizeBytes = " + std::to_string(t.sizeBytes) + " не кратен размеру элемента (" +
                          std::to_string(elementSize.bytes) + ")");
        }
        return Size{t.sizeBytes, true};
    }

    Size sizeOfEnum(const Type& t, const std::string& who) {
        const Type& base = lookup(t.elementTypeId, who, "elementTypeId");
        const PrimitiveInfo* info = kindOf_.at(base.id) == Kind::Primitive ? findPrimitive(base.base) : nullptr;
        if (info == nullptr || !info->isInteger) {
            fail(who, "elementTypeId должен указывать на целый Primitive, а там " + describe(base));
        }
        if (base.qualifiers != 0) {
            fail(who, "базовый тип enum не должен иметь qualifiers");
        }
        // Значение должно помещаться в базовый тип. Знаковость примитивов мы не различаем, поэтому
        // допускаем и знаковое, и беззнаковое прочтение: этим не пропустим явное переполнение,
        // но и не отвергнем правильный enum.
        const unsigned bits = static_cast<unsigned>(info->size) * 8;
        for (std::size_t i = 0; i < t.enumerators.size(); ++i) {
            const Enumerator& e = t.enumerators[i];
            const std::string what = "значение №" + std::to_string(i) + " \"" + e.name + "\"";
            if (e.name.empty()) {
                fail(who, what + ": пустое имя");
            }
            if (hasNul(e.name)) {
                fail(who, what + ": имя содержит символ NUL");
            }
            if (bits < 64) {
                const std::int64_t low = -(std::int64_t{1} << (bits - 1));
                const std::int64_t high = (std::int64_t{1} << bits) - 1;
                if (e.value < low || e.value > high) {
                    fail(who, what + ": значение " + std::to_string(e.value) + " не помещается в базовый тип (" +
                                  std::to_string(bits) + " бит)");
                }
            }
        }
        return Size{info->size, !t.incomplete};
    }

    Size sizeOfModified(const Type& t, const std::string& who) {
        const Type& target = lookup(t.elementTypeId, who, "elementTypeId");
        const Kind targetKind = kindOf_.at(target.id);
        if (targetKind != Kind::Struct && targetKind != Kind::Union && targetKind != Kind::Enum) {
            fail(who, "Modified может ссылаться только на Struct, Union или Enum, а там " + describe(target));
        }
        // Размер Modified равен размеру исходного типа. Неполный тип от Modified полным не становится.
        return sizeOf(target.id);
    }

    Size sizeOfAggregate(const Type& t, const std::string& who) {
        if (t.incomplete) {
            return Size{0, false};
        }
        const bool isUnion = kindOf_.at(t.id) == Kind::Union;
        std::uint64_t previousOffset = 0;
        // Занятые участки в битах: [начало, конец) и номер поля. Нужны, чтобы найти перекрытия.
        std::vector<std::tuple<std::uint64_t, std::uint64_t, std::size_t>> occupied;

        for (std::size_t i = 0; i < t.members.size(); ++i) {
            const Member& m = t.members[i];
            const std::string what = "поле №" + std::to_string(i) + " \"" + m.name + "\"";
            if (m.name.empty()) {
                fail(who, what + ": пустое имя поля");
            }
            if (hasNul(m.name)) {
                fail(who, what + ": имя содержит символ NUL");
            }
            if (m.typeId == 0) {
                fail(who, what + ": typeId не может быть 0");
            }
            const Type& fieldType = lookup(m.typeId, who + ", " + what, "typeId");
            const Size fieldSize = sizeOf(m.typeId);  // здесь же ловится цикл по значению
            if (!fieldSize.known) {
                fail(who, what + ": тип поля неполный (" + describe(fieldType) + "), по значению его использовать нельзя");
            }
            if (fieldSize.bytes == 0) {
                fail(who, what + ": поле не может иметь тип void");
            }

            if (m.bitSize == 0) {
                if (m.bitOffset != 0) {
                    fail(who, what + ": bitOffset задан, а bitSize = 0");
                }
            } else {
                const PrimitiveInfo* info =
                    kindOf_.at(fieldType.id) == Kind::Primitive ? findPrimitive(fieldType.base) : nullptr;
                if (info == nullptr || !info->isInteger) {
                    fail(who, what + ": у битового поля typeId должен указывать на целый Primitive");
                }
                if (static_cast<std::uint64_t>(m.bitOffset) + m.bitSize > fieldSize.bytes * 8) {
                    fail(who, what + ": bitOffset + bitSize больше размера ячейки (" +
                                  std::to_string(fieldSize.bytes * 8) + " бит)");
                }
            }

            if (i > 0 && m.offsetBytes < previousOffset) {
                fail(who, what + ": поля должны идти по возрастанию offsetBytes");
            }
            previousOffset = m.offsetBytes;
            if (isUnion && m.offsetBytes != 0) {
                fail(who, what + ": у поля union offsetBytes должен быть 0");
            }
            if (m.offsetBytes > t.sizeBytes || fieldSize.bytes > t.sizeBytes - m.offsetBytes) {
                fail(who, what + ": выходит за границы типа (offsetBytes + размер больше sizeBytes = " +
                              std::to_string(t.sizeBytes) + ")");
            }

            if (!isUnion) {
                const std::uint64_t start = m.offsetBytes * 8 + (m.bitSize != 0 ? m.bitOffset : 0);
                const std::uint64_t end = start + (m.bitSize != 0 ? m.bitSize : fieldSize.bytes * 8);
                occupied.emplace_back(start, end, i);
            }
        }

        std::sort(occupied.begin(), occupied.end());
        for (std::size_t k = 1; k < occupied.size(); ++k) {
            if (std::get<0>(occupied[k]) < std::get<1>(occupied[k - 1])) {
                fail(who, "поля №" + std::to_string(std::get<2>(occupied[k - 1])) + " и №" +
                              std::to_string(std::get<2>(occupied[k])) +
                              " перекрываются (перекрываться могут только поля union)");
            }
        }
        return Size{t.sizeBytes, true};
    }

    // ---------- проход 3: использование типов ----------

    bool isIncomplete(std::uint32_t id) const {
        auto found = sizes_.find(id);
        return found != sizes_.end() && !found->second.known;
    }

    void checkUses() const {
        for (std::size_t i = 0; i < input_.signatures.size(); ++i) {
            const Signature& s = input_.signatures[i];
            const std::string who = "сигнатура №" + std::to_string(i);
            if (isIncomplete(s.returnTypeId)) {
                fail(who, "возврат неполного типа по значению");
            }
            for (std::size_t a = 0; a < s.argTypeIds.size(); ++a) {
                if (isIncomplete(s.argTypeIds[a])) {
                    fail(who, "аргумент №" + std::to_string(a) + " имеет неполный тип, по значению его передавать нельзя");
                }
            }
        }
        for (const Function& fn : input_.functions) {
            for (const Local& var : fn.locals) {
                if (isIncomplete(var.typeId)) {
                    fail("переменная \"" + var.name + "\" функции \"" + fn.name + "\"",
                         "неполный тип по значению");
                }
            }
        }
        for (const Global& var : input_.globals) {
            if (isIncomplete(var.typeId)) {
                fail("глобальная переменная \"" + var.name + "\"", "неполный тип по значению");
            }
        }
    }
};

}  // namespace

void checkTypes(const Input& input) {
    Checker(input).run();
}

bool isV2Kind(const std::string& kind) {
    return kind == "Struct" || kind == "Union" || kind == "Enum" || kind == "Modified";
}

}  // namespace pdbgen
