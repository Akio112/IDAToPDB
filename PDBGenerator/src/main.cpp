// Тестовый запуск генератора: заполняет Input данными demo_globals.exe (так же, как потом это будет делать
// скрипт из IDA) и вызывает pdbgen::generate. Результат проверяется в WinDbg.
//
// Адреса и размеры ниже верны для demo_globals.exe (см. эталон demo_globals_ref.pdb), для другого exe они будут другими.
#include <cstdint>
#include <exception>
#include <iostream>
#include <utility>
#include <vector>

#include "pdb_generator.hpp"

namespace {

pdbgen::Type makeType(std::uint32_t id, const char* kind, const char* base, std::uint16_t qualifiers,
                      std::uint32_t elementTypeId) {
    pdbgen::Type type;
    type.id = id;
    type.kind = kind;
    type.base = base;
    type.qualifiers = qualifiers;
    type.elementTypeId = elementTypeId;
    return type;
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

// Переменная по адресу RSP + offset (RSP после пролога функции).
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
        std::cerr << "использование: make_pdb <demo_globals.exe> <выходной.pdb>\n";
        return 2;
    }

    pdbgen::Input input;
    input.pePath = argv[1];
    input.outPath = argv[2];
    input.pointerSize = 8;

    // Типы: 1 = int, 2 = const char, 3 = const char*, 4 = int[4].
    input.types.push_back(makeType(1, "Primitive", "Int32", 0, 0));
    input.types.push_back(makeType(2, "Primitive", "NarrowCharacter", 1, 0));
    input.types.push_back(makeType(3, "Pointer", "", 0, 2));
    pdbgen::Type intArray4 = makeType(4, "Array", "", 0, 1);
    intArray4.sizeBytes = 16;  // полный размер массива: 4 элемента по 4 байта
    input.types.push_back(intArray4);

    // Сигнатуры: 0 = int(int, int), 1 = int(const char*), 2 = int().
    input.signatures.push_back(makeSignature(1, {1, 1}));
    input.signatures.push_back(makeSignature(1, {3}));
    input.signatures.push_back(makeSignature(1, {}));

    // Функции (rva и размеры из эталонного PDB) и их переменные (смещения от RSP тоже из эталона,
    // сверены с дизассемблером: например, my_add после "push rax" хранит a в [rsp+0], b в [rsp+4]).
    input.functions.push_back(makeFunction("my_add", 4096, 17, 0,
                                           {makeLocal("a", 1, 0), makeLocal("b", 1, 4)}));
    input.functions.push_back(makeFunction("my_multiply", 4128, 18, 0,
                                           {makeLocal("a", 1, 0), makeLocal("b", 1, 4)}));
    input.functions.push_back(makeFunction("my_check_password", 4160, 174, 1,
                                           {makeLocal("s", 3, 16), makeLocal("p", 3, 8)}));
    input.functions.push_back(makeFunction("main", 4336, 105, 2,
                                           {makeLocal("x", 1, 48), makeLocal("y", 1, 44)}));

    // Глобальные переменные (секция .data начинается с RVA 0x3000).
    input.globals.push_back(makeGlobal("g_counter", 0x3000, 1));  // int
    input.globals.push_back(makeGlobal("g_name", 0x3008, 3));     // const char*
    input.globals.push_back(makeGlobal("g_table", 0x3010, 4));    // int[4]

    try {
        pdbgen::generate(input);
    } catch (const std::exception& error) {
        std::cerr << "ошибка: " << error.what() << '\n';
        return 1;
    }
    std::cout << "готово: " << input.outPath << '\n';
    return 0;
}
