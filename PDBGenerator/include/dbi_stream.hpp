// ===== Поток DBI (поток №3 в PDB) =====
// Это "оглавление" PDB: из каких модулей (объектных файлов) собран exe,
// где в секциях лежит код каждого модуля, какие исходные файлы использовались.
#pragma once

#include <cstdint>

#include "llvm/ADT/ArrayRef.h"
#include "llvm/ADT/StringRef.h"
#include "llvm/DebugInfo/CodeView/TypeIndex.h"
#include "llvm/DebugInfo/PDB/Native/PDBFileBuilder.h"
#include "llvm/Support/Allocator.h"
#include "llvm/Support/Error.h"
#include "pe_image.hpp"

// Один параметр или локальная переменная функции (запись S_REGREL32):
// "переменная лежит по адресу <регистр> + <смещение>".
struct LocalVariable {
    llvm::StringRef name;
    llvm::codeview::TypeIndex type;        // тип переменной в TPI (часть Анны)
    llvm::codeview::RegisterId baseRegister;  // RSP/RBP (x64) или ESP/EBP (x86)
    std::int32_t offset;                   // смещение от регистра, может быть отрицательным
};

// Одна функция для символьного потока модуля (запись S_GPROC32).
struct FunctionSymbol {
    llvm::StringRef name;
    std::uint16_t segment;           // номер секции, с 1 (.text = 1)
    std::uint32_t offset;            // смещение начала функции внутри секции
    std::uint32_t size;              // размер кода функции в байтах
    llvm::codeview::TypeIndex type;  // номер сигнатуры функции в TPI (часть Анны)
    llvm::ArrayRef<LocalVariable> locals;  // параметры и локальные переменные
};

// Одна глобальная переменная (запись S_GDATA32 в глобальном потоке).
struct GlobalVariable {
    llvm::StringRef name;
    std::uint16_t segment;           // номер секции, с 1 (.data обычно 3)
    std::uint32_t offset;            // смещение переменной внутри секции
    llvm::codeview::TypeIndex type;  // тип переменной в TPI (часть Анны)
};

// Пользовательский тип (struct/union) для записи S_UDT в глобальном потоке:
// "тип с таким именем описан в TPI под таким номером". type — номер ОПРЕДЕЛЕНИЯ, а не объявления
// (так делает lld, см. эталон structs_test/reference/demo_structs_dump.txt).
struct UserDefinedType {
    llvm::StringRef name;
    llvm::codeview::TypeIndex type;  // номер полного определения в TPI (часть Анны)
};

struct DbiInput {
    const PeImage& image;
    llvm::StringRef moduleName;                // например "demo.obj"
    llvm::ArrayRef<llvm::StringRef> sources;   // например {"demo.c"}
    llvm::BumpPtrAllocator& allocator;         // хранит байты символов, должен жить до builder.commit()
    llvm::ArrayRef<FunctionSymbol> functions;  // функции модуля
    llvm::ArrayRef<GlobalVariable> globals;    // глобальные переменные
    llvm::ArrayRef<UserDefinedType> udts;      // struct/union для S_UDT (контракт v2)
};

// Заполняет DbiStreamBuilder. Сами байты потока LLVM запишет при builder.commit().
llvm::Error buildDbiStream(llvm::pdb::PDBFileBuilder& builder, const DbiInput& input);
