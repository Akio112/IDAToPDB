// Публичный интерфейс генератора PDB. Этот файл не включает заголовки LLVM,
// чтобы обёртку (pybind11) можно было собрать без них.
#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace pdbgen {

// Поле структуры или union (контракт v2).
struct Member {
    std::string name;
    std::uint32_t typeId = 0;          // тип поля, id из Input::types (не 0)
    std::uint64_t offsetBytes = 0;     // смещение от начала структуры в байтах; у union всегда 0
    std::uint8_t bitSize = 0;          // 0 — обычное поле; > 0 — битовое поле такой ширины
    std::uint8_t bitOffset = 0;        // только для битового поля: номер первого бита внутри
                                       // ячейки типа typeId, лежащей по offsetBytes
};

// Одно значение enum (контракт v2).
struct Enumerator {
    std::string name;
    std::int64_t value = 0;
};

// Один тип. Правила v1 не изменились, v2 добавляет Struct, Union, Enum и Modified.
// Какие поля и значения допустимы для каждого kind, проверяет checkTypes() (src/type_check.cpp).
struct Type {
    std::uint32_t id = 0;              // уникальный, не 0; это не CodeView TypeIndex
    std::string kind;                  // "Primitive", "Pointer", "LValueReference", "RValueReference", "Array",
                                       // v2: "Struct", "Union", "Enum", "Modified"
    std::string base;                  // имя llvm::codeview::SimpleTypeKind, только для Primitive ("Int32")
    std::uint16_t qualifiers = 0;      // битовая маска: 1 const, 2 volatile, 4 unaligned, 8 restrict.
                                       // У Struct/Union/Enum всегда 0: const struct Foo — это Modified
    std::uint32_t elementTypeId = 0;   // id вложенного типа (Pointer, ссылки, Array);
                                       // v2: у Enum — базовый целый Primitive, у Modified — исходный Struct/Union/Enum
    std::uint64_t sizeBytes = 0;       // полный размер в байтах: у Array и (v2) у Struct/Union; у остальных 0

    // v2, только для Struct/Union/Enum:
    std::string name;                  // имя типа, не пустое, уникальное среди Struct/Union/Enum
    bool incomplete = false;           // известно только имя (поля неизвестны); sizeBytes = 0
    std::vector<Member> members;       // Struct/Union, по возрастанию offsetBytes
    std::vector<Enumerator> enumerators;  // Enum
    std::string uniqueName;            // необязательное уникальное имя для CodeView
};

// Сигнатура функции. Номер сигнатуры это её позиция в Input::signatures (с нуля).
struct Signature {
    std::uint32_t returnTypeId = 0;
    std::vector<std::uint32_t> argTypeIds;
    std::string callingConvention = "NearC";  // "NearC", "NearPascal", "NearFast", "NearStdCall", "ThisCall"
    bool variadic = false;
};

// Параметр или локальная переменная функции из IDA: "лежит по адресу baseRegister + offset".
struct Local {
    std::string name;
    std::uint32_t typeId = 0;          // id из Input::types, 0 если тип неизвестен
    std::string baseRegister = "RSP";  // "RSP" или "RBP" (pointerSize 8), "ESP" или "EBP" (pointerSize 4)
    std::int32_t offset = 0;           // смещение от регистра; для RSP — от RSP после пролога функции
};

// Одна функция из IDA.
struct Function {
    std::string name;
    std::uint32_t rva = 0;             // адрес функции минус ImageBase
    std::uint32_t size = 0;            // размер кода в байтах
    std::int32_t signatureIndex = -1;  // номер в Input::signatures, -1 если тип неизвестен
    // Параметры и локальные переменные (можно пустой). Порядок важен: сначала параметры, в порядке
    // аргументов сигнатуры, потом остальные переменные. WinDbg считает параметрами первые N записей
    // S_REGREL32, где N — число аргументов в типе функции.
    std::vector<Local> locals;
};

// Одна глобальная переменная из IDA.
struct Global {
    std::string name;
    std::uint32_t rva = 0;             // адрес переменной минус ImageBase
    std::uint32_t typeId = 0;          // id из Input::types, 0 если тип неизвестен
};

struct Input {
    std::string pePath;                // путь к исходному .exe (из него берутся GUID, Age и секции)
    std::string outPath;               // куда записать .pdb
    std::uint8_t pointerSize = 8;      // 4 или 8
    std::vector<Type> types;
    std::vector<Signature> signatures;
    std::vector<Function> functions;
    std::vector<Global> globals;
};

// Строит PDB и записывает его в input.outPath.
// Имена модуля и исходного файла в PDB берутся из имени .exe (demo.exe -> demo.obj, demo.c).
// При любой ошибке (неверные данные, нет файла, сбой LLVM) бросает std::runtime_error с понятным текстом.
void generate(const Input& input);

// Одна секция exe в памяти: [rva, rva + size).
struct SectionRange {
    std::uint32_t rva = 0;
    std::uint32_t size = 0;
};

// Секции exe в том виде, в каком их видит generate(): функция или переменная, чей rva не попал
// ни в одну из них, вызовет исключение в generate(). Нужна обёртке, чтобы заранее убрать такие
// записи и написать о них в отчёт. При ошибке чтения exe бросает std::runtime_error.
std::vector<SectionRange> readSectionRanges(const std::string& pePath);

}  // namespace pdbgen
