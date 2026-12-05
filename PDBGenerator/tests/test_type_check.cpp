// Сборка и запуск (из папки PDBGenerator, LLVM не нужен):
//   clang++ -std=c++17 -Iinclude src/type_check.cpp tests/test_type_check.cpp -o test_type_check.exe
//   .\test_type_check.exe
// Проверка checkTypes: правильные данные проходят, каждое нарушение даёт ожидаемую ошибку.
#include <functional>
#include <iostream>
#include <stdexcept>
#include <string>

#include "type_check.hpp"

using namespace pdbgen;

namespace {

int failures = 0;

Type prim(std::uint32_t id, const char* base, std::uint16_t q = 0) {
    Type t; t.id = id; t.kind = "Primitive"; t.base = base; t.qualifiers = q; return t;
}
Type ptr(std::uint32_t id, std::uint32_t to, std::uint16_t q = 0) {
    Type t; t.id = id; t.kind = "Pointer"; t.elementTypeId = to; t.qualifiers = q; return t;
}
Type arr(std::uint32_t id, std::uint32_t elem, std::uint64_t size) {
    Type t; t.id = id; t.kind = "Array"; t.elementTypeId = elem; t.sizeBytes = size; return t;
}
Type udt(std::uint32_t id, const char* kind, const char* name, std::uint64_t size, std::vector<Member> members = {}) {
    Type t; t.id = id; t.kind = kind; t.name = name; t.sizeBytes = size; t.members = std::move(members); return t;
}
Type incomplete(std::uint32_t id, const char* name) {
    Type t; t.id = id; t.kind = "Struct"; t.name = name; t.incomplete = true; return t;
}
Type modified(std::uint32_t id, std::uint32_t of, std::uint16_t q) {
    Type t; t.id = id; t.kind = "Modified"; t.elementTypeId = of; t.qualifiers = q; return t;
}
Type enumT(std::uint32_t id, const char* name, std::uint32_t base, std::vector<Enumerator> values) {
    Type t; t.id = id; t.kind = "Enum"; t.name = name; t.elementTypeId = base; t.enumerators = std::move(values); return t;
}
Member field(const char* name, std::uint32_t typeId, std::uint64_t offset, std::uint8_t bits = 0, std::uint8_t bitOff = 0) {
    Member m; m.name = name; m.typeId = typeId; m.offsetBytes = offset; m.bitSize = bits; m.bitOffset = bitOff; return m;
}

Input make(std::vector<Type> types) {
    Input in;
    in.types = std::move(types);
    return in;
}

void expectOk(const char* title, const Input& in) {
    try {
        checkTypes(in);
        std::cout << "ok     " << title << "\n";
    } catch (const std::exception& e) {
        ++failures;
        std::cout << "ОШИБКА " << title << ": неожиданное исключение: " << e.what() << "\n";
    }
}

void expectError(const char* title, const Input& in, const std::string& fragment) {
    try {
        checkTypes(in);
        ++failures;
        std::cout << "ОШИБКА " << title << ": исключения не было\n";
    } catch (const std::exception& e) {
        const std::string text = e.what();
        if (text.find(fragment) == std::string::npos) {
            ++failures;
            std::cout << "ОШИБКА " << title << ": нет фрагмента \"" << fragment << "\" в: " << text << "\n";
        } else {
            std::cout << "ok     " << title << "\n         -> " << text << "\n";
        }
    }
}

}  // namespace

int main() {
    // ---------- правильные данные ----------

    // v1: как demo_globals (int, const char*, int[4]).
    expectOk("v1: int, const char*, int[4]",
             make({prim(1, "Int32"), prim(2, "SignedCharacter", 1), ptr(3, 2), arr(4, 1, 16)}));

    // Пример из раздела 3 контракта.
    expectOk("контракт, раздел 3",
             make({prim(1, "Int32"), prim(2, "Int64"), prim(3, "UInt32"),
                   udt(10, "Struct", "_LIST_ENTRY", 16, {field("Flink", 11, 0), field("Blink", 11, 8)}),
                   ptr(11, 10),
                   udt(20, "Struct", "__anon_20", 8, {field("LowPart", 3, 0), field("HighPart", 1, 4)}),
                   udt(21, "Union", "_LARGE_INTEGER", 8, {field("u", 20, 0), field("QuadPart", 2, 0)}),
                   enumT(30, "_POOL_TYPE", 1, {{"NonPagedPool", 0}, {"PagedPool", 1}}),
                   incomplete(40, "_KTHREAD"), ptr(41, 40)}));

    // Пример из раздела 7 контракта (Modified, Node* const, Point[3]).
    expectOk("контракт, раздел 7",
             make({prim(1, "Int32"), ptr(2, 1), ptr(3, 2),
                   udt(4, "Struct", "Point", 8, {field("x", 1, 0), field("y", 1, 4)}),
                   udt(5, "Struct", "Node", 24, {field("position", 4, 0), field("data", 3, 8), field("next", 7, 16)}),
                   modified(6, 5, 1), ptr(7, 6), ptr(8, 5, 1), arr(9, 4, 24)}));

    // То, что собрал clang для demo_structs.c: битовые поля в одной ячейке.
    expectOk("битовые поля a:3, b:5 в одной ячейке и обычное поле",
             make({prim(1, "UInt32"),
                   udt(2, "Struct", "Flags", 8, {field("a", 1, 0, 3, 0), field("b", 1, 0, 5, 3), field("c", 1, 4)})}));

    expectOk("enum из демо (RED, GREEN=5, BLUE)",
             make({prim(1, "Int32"), enumT(2, "Color", 1, {{"RED", 0}, {"GREEN", 5}, {"BLUE", 6}})}));

    expectOk("пустой enum", make({prim(1, "Int32"), enumT(2, "Empty", 1, {})}));

    expectOk("указатель на неполный тип и на Modified неполного",
             make({incomplete(1, "Opaque"), ptr(2, 1), modified(3, 1, 1), ptr(4, 3)}));

    expectOk("поле-указатель на самого себя (граф с циклом через указатель)",
             make({udt(1, "Struct", "Node", 8, {field("next", 2, 0)}), ptr(2, 1)}));

    // ---------- нарушения ----------

    expectError("id = 0", make({prim(0, "Int32")}), "id не может быть 0");
    expectError("повтор id", make({prim(1, "Int32"), prim(1, "Int64")}), "id повторяется");
    expectError("неизвестный kind", make({[] { Type t = prim(1, "Int32"); t.kind = "Class"; return t; }()}), "неизвестный kind");
    expectError("неизвестный base", make({prim(1, "Int128")}), "неизвестное имя примитивного типа");
    expectError("неизвестные биты qualifiers", make({prim(1, "Int32", 16)}), "неизвестные биты");
    expectError("restrict у Primitive", make({prim(1, "Int32", 8)}), "restrict разрешён только у Pointer");
    expectError("restrict у Modified",
                make({udt(1, "Struct", "A", 4, {}), modified(2, 1, 8)}), "restrict разрешён только у Pointer");

    expectError("qualifiers у Struct (старый способ)",
                make({[] { Type t = udt(1, "Struct", "A", 4); t.qualifiers = 1; return t; }()}), "отдельной записью Modified");
    expectError("Modified без квалификаторов", make({udt(1, "Struct", "A", 4), modified(2, 1, 0)}), "ничего не квалифицирует");
    expectError("Modified на Primitive", make({prim(1, "Int32"), modified(2, 1, 1)}), "только на Struct, Union или Enum");
    expectError("Modified на Modified",
                make({udt(1, "Struct", "A", 4), modified(2, 1, 1), modified(3, 2, 2)}), "только на Struct, Union или Enum");
    expectError("qualifiers у ссылки",
                make({prim(1, "Int32"), [] { Type t = ptr(2, 1, 1); t.kind = "LValueReference"; return t; }()}),
                "у ссылки и массива qualifiers должен быть 0");

    expectError("Struct без имени", make({udt(1, "Struct", "", 4)}), "name обязателен");
    expectError("два типа с одним именем",
                make({udt(1, "Struct", "A", 4), udt(2, "Union", "A", 4)}), "уже занято типом id=1");
    expectError("name у Primitive", make({[] { Type t = prim(1, "Int32"); t.name = "x"; return t; }()}), "задаются только у Struct");
    expectError("повтор uniqueName",
                make({[] { Type t = udt(1, "Struct", "A", 4); t.uniqueName = "u"; return t; }(),
                      [] { Type t = udt(2, "Struct", "B", 4); t.uniqueName = "u"; return t; }()}), "uniqueName");

    expectError("incomplete с размером",
                make({[] { Type t = incomplete(1, "A"); t.sizeBytes = 4; return t; }()}), "members пустой и sizeBytes = 0");
    expectError("полная структура с размером 0", make({udt(1, "Struct", "A", 0)}), "sizeBytes должен быть больше 0");
    expectError("неполный тип как поле",
                make({prim(1, "Int32"), incomplete(2, "Opaque"),
                      udt(3, "Struct", "A", 8, {field("o", 2, 0)})}), "неполный");
    expectError("неполный тип как элемент массива",
                make({incomplete(1, "Opaque"), arr(2, 1, 8)}), "неполный тип");
    expectError("неполный тип в аргументе",
                [] { Input in = make({incomplete(1, "Opaque")}); Signature s; s.argTypeIds = {1}; in.signatures.push_back(s); return in; }(),
                "по значению");
    expectError("неполный тип в глобальной переменной",
                [] { Input in = make({incomplete(1, "Opaque")}); Global g; g.name = "g"; g.typeId = 1; in.globals.push_back(g); return in; }(),
                "неполный тип по значению");
    expectError("неполный тип через Modified в переменной",
                [] { Input in = make({incomplete(1, "Opaque"), modified(2, 1, 1)}); Global g; g.name = "g"; g.typeId = 2; in.globals.push_back(g); return in; }(),
                "неполный тип по значению");

    expectError("поле выходит за размер",
                make({prim(1, "Int32"), udt(2, "Struct", "A", 6, {field("a", 1, 0), field("b", 1, 4)})}), "выходит за границы");
    expectError("перекрытие полей структуры",
                make({prim(1, "Int32"), udt(2, "Struct", "A", 8, {field("a", 1, 0), field("b", 1, 2)})}), "перекрываются");
    expectError("перекрытие битовых полей",
                make({prim(1, "UInt32"), udt(2, "Struct", "A", 4, {field("a", 1, 0, 4, 0), field("b", 1, 0, 4, 3)})}), "перекрываются");
    expectError("у поля union ненулевое смещение",
                make({prim(1, "Int32"), udt(2, "Union", "U", 8, {field("a", 1, 0), field("b", 1, 4)})}), "offsetBytes должен быть 0");
    expectError("поля не по возрастанию",
                make({prim(1, "Int32"), udt(2, "Struct", "A", 8, {field("a", 1, 4), field("b", 1, 0)})}), "по возрастанию");
    expectError("пустое имя поля",
                make({prim(1, "Int32"), udt(2, "Struct", "A", 4, {field("", 1, 0)})}), "пустое имя поля");
    expectError("поле void",
                make({prim(1, "Void"), udt(2, "Struct", "A", 4, {field("v", 1, 0)})}), "void");
    expectError("typeId поля отсутствует",
                make({udt(1, "Struct", "A", 4, {field("x", 99, 0)})}), "такого id нет");
    expectError("bitOffset без bitSize",
                make({prim(1, "UInt32"), udt(2, "Struct", "A", 4, {field("a", 1, 0, 0, 3)})}), "bitOffset задан");
    expectError("битовое поле шире ячейки",
                make({prim(1, "UInt32"), udt(2, "Struct", "A", 8, {field("a", 1, 0, 30, 5)})}), "больше размера ячейки");
    expectError("битовое поле не целого типа",
                make({prim(1, "Float32"), udt(2, "Struct", "A", 4, {field("a", 1, 0, 3, 0)})}), "целый Primitive");

    expectError("цикл по значению A<->B",
                make({udt(1, "Struct", "A", 8, {field("b", 2, 0)}), udt(2, "Struct", "B", 8, {field("a", 1, 0)})}),
                "содержит сам себя по значению");
    expectError("цикл по значению через Modified",
                make({udt(1, "Struct", "A", 8, {field("c", 2, 0)}), modified(2, 1, 1)}), "содержит сам себя по значению");
    expectError("цикл по значению через массив",
                make({udt(1, "Struct", "A", 16, {field("arr", 2, 0)}), arr(2, 1, 16)}), "содержит сам себя по значению");

    expectError("массив с размером не кратным элементу",
                make({prim(1, "Int32"), arr(2, 1, 10)}), "не кратен");
    expectError("массив void", make({prim(1, "Void"), arr(2, 1, 4)}), "нулевой размер");
    expectError("массив ссылок",
                make({prim(1, "Int32"), [] { Type t = ptr(2, 1); t.kind = "LValueReference"; return t; }(), arr(3, 2, 16)}),
                "массив ссылок");
    expectError("sizeBytes у указателя", make({prim(1, "Int32"), [] { Type t = ptr(2, 1); t.sizeBytes = 8; return t; }()}), "должен быть 0");

    expectError("enum с нецелой основой", make({prim(1, "Float32"), enumT(2, "E", 1, {})}), "целый Primitive");
    expectError("enum с основой не Primitive",
                make({prim(1, "Int32"), ptr(2, 1), enumT(3, "E", 2, {})}), "целый Primitive");
    expectError("sizeBytes у enum",
                make({prim(1, "Int32"), [] { Type t = enumT(2, "E", 1, {}); t.sizeBytes = 4; return t; }()}), "sizeBytes не задаётся");
    expectError("значение enum не помещается в 8 бит",
                make({prim(1, "Byte"), enumT(2, "E", 1, {{"BIG", 300}})}), "не помещается");
    expectError("пустое имя enumerator", make({prim(1, "Int32"), enumT(2, "E", 1, {{"", 1}})}), "пустое имя");

    // Явная проверка NUL (имя собираем строкой, а не через const char*).
    {
        Type t = udt(1, "Struct", "A", 4);
        t.name = std::string("A\0B", 3);
        expectError("NUL в имени типа", make({t}), "символ NUL");
    }

    std::cout << (failures == 0 ? "\nВсе проверки пройдены\n" : "\nЕСТЬ ОШИБКИ\n");
    return failures == 0 ? 0 : 1;
}
