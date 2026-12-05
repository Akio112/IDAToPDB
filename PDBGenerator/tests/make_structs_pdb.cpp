// Тестовый запуск генератора на типах контракта v2: заполняет Input данными demo_structs.exe
// (examples/demo_structs.c) и вызывает pdbgen::generate. Результат сравнивается с эталоном
// structs_test/reference/demo_structs.pdb (llvm-pdbutil) и проверяется в WinDbg.
//
// Адреса, размеры функций и смещения переменных взяты из эталона (demo_structs_dump.txt).
// Для другого exe они будут другими.
#include <cstdint>
#include <exception>
#include <iostream>
#include <utility>
#include <vector>

#include "pdb_generator.hpp"

namespace {

pdbgen::Type makePrimitive(std::uint32_t id, const char* base) {
    pdbgen::Type type;
    type.id = id;
    type.kind = "Primitive";
    type.base = base;
    return type;
}

pdbgen::Type makePointer(std::uint32_t id, std::uint32_t elementTypeId) {
    pdbgen::Type type;
    type.id = id;
    type.kind = "Pointer";
    type.elementTypeId = elementTypeId;
    return type;
}

// Struct или Union. kind = "Struct" или "Union".
pdbgen::Type makeRecord(std::uint32_t id, const char* kind, const char* name, std::uint64_t sizeBytes,
                        std::vector<pdbgen::Member> members) {
    pdbgen::Type type;
    type.id = id;
    type.kind = kind;
    type.name = name;
    type.sizeBytes = sizeBytes;
    type.members = std::move(members);
    return type;
}

pdbgen::Member makeMember(const char* name, std::uint32_t typeId, std::uint64_t offsetBytes,
                          std::uint8_t bitSize = 0, std::uint8_t bitOffset = 0) {
    pdbgen::Member member;
    member.name = name;
    member.typeId = typeId;
    member.offsetBytes = offsetBytes;
    member.bitSize = bitSize;
    member.bitOffset = bitOffset;
    return member;
}

pdbgen::Signature makeSignature(std::uint32_t returnTypeId, std::vector<std::uint32_t> args) {
    pdbgen::Signature signature;
    signature.returnTypeId = returnTypeId;
    signature.argTypeIds = std::move(args);
    return signature;
}

pdbgen::Global makeGlobal(const char* name, std::uint32_t rva, std::uint32_t typeId) {
    pdbgen::Global var;
    var.name = name;
    var.rva = rva;
    var.typeId = typeId;
    return var;
}

pdbgen::Local makeLocal(const char* name, std::uint32_t typeId, std::int32_t offset) {
    pdbgen::Local var;
    var.name = name;
    var.typeId = typeId;
    var.baseRegister = "RSP";
    var.offset = offset;
    return var;
}

pdbgen::Function makeFunction(const char* name, std::uint32_t rva, std::uint32_t size,
                              std::int32_t signatureIndex, std::vector<pdbgen::Local> locals) {
    pdbgen::Function fn;
    fn.name = name;
    fn.rva = rva;
    fn.size = size;
    fn.signatureIndex = signatureIndex;
    fn.locals = std::move(locals);
    return fn;
}

}  // namespace

int main(int argc, char** argv) {
    if (argc != 3) {
        std::cerr << "использование: make_structs_pdb <demo_structs.exe> <выходной.pdb>\n";
        return 2;
    }

    pdbgen::Input input;
    input.pePath = argv[1];
    input.outPath = argv[2];
    input.pointerSize = 8;

    // Примитивы.
    enum : std::uint32_t { kInt = 1, kUInt = 2, kInt64 = 3, kFloat = 4 };
    input.types.push_back(makePrimitive(kInt, "Int32"));
    input.types.push_back(makePrimitive(kUInt, "UInt32"));
    input.types.push_back(makePrimitive(kInt64, "Int64Quad"));  // long long
    input.types.push_back(makePrimitive(kFloat, "Float32"));

    // struct Point { int x; int y; };
    enum : std::uint32_t { kPoint = 10 };
    input.types.push_back(makeRecord(kPoint, "Struct", "Point", 8,
                                     {makeMember("x", kInt, 0), makeMember("y", kInt, 4)}));

    // struct Node { struct Point pos; int *data; struct Node *next; };  — указатель на себя
    enum : std::uint32_t { kIntPtr = 11, kNodePtr = 12, kNode = 13 };
    input.types.push_back(makePointer(kIntPtr, kInt));
    input.types.push_back(makePointer(kNodePtr, kNode));
    input.types.push_back(makeRecord(kNode, "Struct", "Node", 24,
                                     {makeMember("pos", kPoint, 0), makeMember("data", kIntPtr, 8),
                                      makeMember("next", kNodePtr, 16)}));

    // union Number { int i; long long q; };  — у union все смещения 0
    enum : std::uint32_t { kNumber = 14 };
    input.types.push_back(makeRecord(kNumber, "Union", "Number", 8,
                                     {makeMember("i", kInt, 0), makeMember("q", kInt64, 0)}));

    // struct Flags { unsigned a : 3; unsigned b : 5; unsigned c; };
    // a и b лежат в одной ячейке unsigned по смещению 0, bitOffset — номер бита внутри ячейки.
    enum : std::uint32_t { kFlags = 15 };
    input.types.push_back(makeRecord(kFlags, "Struct", "Flags", 8,
                                     {makeMember("a", kUInt, 0, 3, 0), makeMember("b", kUInt, 0, 5, 3),
                                      makeMember("c", kUInt, 4)}));

    // enum Color { RED, GREEN = 5, BLUE };
    enum : std::uint32_t { kColor = 16 };
    pdbgen::Type color;
    color.id = kColor;
    color.kind = "Enum";
    color.name = "Color";
    color.elementTypeId = kInt;
    color.enumerators = {{"RED", 0}, {"GREEN", 5}, {"BLUE", 6}};
    input.types.push_back(color);

    // struct Opaque;  — известно только имя, ссылаться можно только через указатель
    enum : std::uint32_t { kOpaque = 17, kOpaquePtr = 18 };
    pdbgen::Type opaque;
    opaque.id = kOpaque;
    opaque.kind = "Struct";
    opaque.name = "Opaque";
    opaque.incomplete = true;
    input.types.push_back(opaque);
    input.types.push_back(makePointer(kOpaquePtr, kOpaque));

    // struct Wrap { union { int lo; float f; } u; struct { int a; int b; } inner; };
    // Безымянным типам имя придумывает парсер: __anon_<id> (контракт v2, раздел 2).
    enum : std::uint32_t { kAnonUnion = 19, kAnonStruct = 20, kWrap = 21 };
    input.types.push_back(makeRecord(kAnonUnion, "Union", "__anon_19", 4,
                                     {makeMember("lo", kInt, 0), makeMember("f", kFloat, 0)}));
    input.types.push_back(makeRecord(kAnonStruct, "Struct", "__anon_20", 8,
                                     {makeMember("a", kInt, 0), makeMember("b", kInt, 4)}));
    input.types.push_back(makeRecord(kWrap, "Struct", "Wrap", 12,
                                     {makeMember("u", kAnonUnion, 0), makeMember("inner", kAnonStruct, 4)}));

    // const struct Point — отдельная запись Modified, и указатель на неё.
    enum : std::uint32_t { kConstPoint = 22, kConstPointPtr = 23 };
    pdbgen::Type constPoint;
    constPoint.id = kConstPoint;
    constPoint.kind = "Modified";
    constPoint.qualifiers = 1;  // const
    constPoint.elementTypeId = kPoint;
    input.types.push_back(constPoint);
    input.types.push_back(makePointer(kConstPointPtr, kConstPoint));

    // Сигнатуры: 0 = Point(int, int), 1 = int(Point), 2 = int(Color), 3 = int(Opaque*), 4 = int().
    input.signatures.push_back(makeSignature(kPoint, {kInt, kInt}));
    input.signatures.push_back(makeSignature(kInt, {kPoint}));
    input.signatures.push_back(makeSignature(kInt, {kColor}));
    input.signatures.push_back(makeSignature(kInt, {kOpaquePtr}));
    input.signatures.push_back(makeSignature(kInt, {}));

    // Функции (.text с RVA 0x1000) и их переменные: смещения от RSP после пролога, из эталона.
    input.functions.push_back(makeFunction("make_point", 0x1000, 36, 0,
                                           {makeLocal("x", kInt, 0), makeLocal("y", kInt, 4),
                                            makeLocal("p", kPoint, 8)}));
    input.functions.push_back(makeFunction("sum_point", 0x1030, 14, 1, {makeLocal("p", kPoint, 0)}));
    input.functions.push_back(makeFunction("color_value", 0x1040, 11, 2, {makeLocal("c", kColor, 4)}));
    input.functions.push_back(makeFunction("opaque_is_null", 0x1050, 20, 3, {makeLocal("p", kOpaquePtr, 0)}));
    input.functions.push_back(makeFunction("main", 0x1070, 122, 4, {makeLocal("p", kPoint, 44)}));

    // Глобальные переменные: .rdata с RVA 0x2000 (const), .data с RVA 0x3000.
    input.globals.push_back(makeGlobal("g_point", 0x3000, kPoint));
    input.globals.push_back(makeGlobal("g_flags", 0x3008, kFlags));
    input.globals.push_back(makeGlobal("g_color", 0x3010, kColor));
    input.globals.push_back(makeGlobal("g_pcp", 0x3018, kConstPointPtr));
    input.globals.push_back(makeGlobal("g_number", 0x3020, kNumber));
    input.globals.push_back(makeGlobal("g_wrap", 0x3028, kWrap));
    input.globals.push_back(makeGlobal("g_opaque", 0x3038, kOpaquePtr));
    input.globals.push_back(makeGlobal("g_node", 0x3040, kNode));
    input.globals.push_back(makeGlobal("g_const_point", 0x2000, kConstPoint));

    try {
        pdbgen::generate(input);
    } catch (const std::exception& error) {
        std::cerr << "ошибка: " << error.what() << '\n';
        return 1;
    }
    std::cout << "готово: " << input.outPath << '\n';
    return 0;
}
