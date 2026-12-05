// Реализация pdbgen::generate: собирает целый PDB из данных, пришедших в Input.
// Здесь та же последовательность, что раньше была в main.cpp, плюс перевод входных
// структур в формат TPI и превращение ошибок LLVM в исключения.
#include "pdb_generator.hpp"

#include <cstddef>
#include <cstdint>
#include <stdexcept>
#include <string>
#include <vector>

#include "dbi_stream.hpp"
#include "info_stream.hpp"
#include "llvm/DebugInfo/CodeView/CodeView.h"
#include "llvm/DebugInfo/CodeView/GUID.h"
#include "llvm/DebugInfo/CodeView/TypeIndex.h"
#include "llvm/DebugInfo/MSF/MSFBuilder.h"
#include "llvm/DebugInfo/PDB/Native/GSIStreamBuilder.h"
#include "llvm/DebugInfo/PDB/Native/PDBFileBuilder.h"
#include "llvm/DebugInfo/PDB/Native/RawConstants.h"
#include "llvm/DebugInfo/PDB/Native/TpiStreamBuilder.h"
#include "llvm/Support/Allocator.h"
#include "llvm/Support/Error.h"
#include "llvm/Support/Path.h"
#include "pe_image.hpp"
#include "section_lookup.hpp"
#include "tpi_stream.hpp"
#include "type_check.hpp"

namespace pdbgen {
namespace {

// ---------- ошибки: из "коробок" LLVM в исключения ----------

[[noreturn]] void throwLlvmError(llvm::Error err) {
    throw std::runtime_error(llvm::toString(std::move(err)));
}

// Если в Error лежит ошибка, бросает исключение. Если всё хорошо, ничего не делает.
void checkError(llvm::Error err) {
    if (err) {
        throwLlvmError(std::move(err));
    }
}

// Достаёт результат из Expected или бросает исключение с текстом ошибки.
template <typename T>
T takeValue(llvm::Expected<T> value) {
    if (!value) {
        throwLlvmError(value.takeError());
    }
    return std::move(*value);
}

// ---------- перевод строк из Input в enum ----------

TypeKind parseKind(const std::string& name) {
    if (name == "Primitive") return TypeKind::Primitive;
    if (name == "Pointer") return TypeKind::Pointer;
    if (name == "LValueReference") return TypeKind::LValueReference;
    if (name == "RValueReference") return TypeKind::RValueReference;
    if (name == "Array") return TypeKind::Array;
    // Контракт v2. В TPI Анны структура называется Structure, у нас в контракте — Struct.
    if (name == "Struct") return TypeKind::Structure;
    if (name == "Union") return TypeKind::Union;
    if (name == "Enum") return TypeKind::Enum;
    if (name == "Modified") return TypeKind::Modified;
    throw std::runtime_error("pdbgen: неизвестный kind типа: \"" + name + "\"");
}

struct NamedBase {
    const char* name;
    llvm::codeview::SimpleTypeKind value;
};

// Имена совпадают с именами llvm::codeview::SimpleTypeKind. Добавлять новые сюда по мере надобности.
#define PDBGEN_BASE(n) {#n, llvm::codeview::SimpleTypeKind::n}
const NamedBase kBases[] = {
    PDBGEN_BASE(Void),
    PDBGEN_BASE(Boolean8),
    PDBGEN_BASE(SignedCharacter),
    PDBGEN_BASE(UnsignedCharacter),
    PDBGEN_BASE(NarrowCharacter),
    PDBGEN_BASE(WideCharacter),
    PDBGEN_BASE(SByte),
    PDBGEN_BASE(Byte),
    PDBGEN_BASE(Int16Short),
    PDBGEN_BASE(UInt16Short),
    PDBGEN_BASE(Int16),
    PDBGEN_BASE(UInt16),
    PDBGEN_BASE(Int32Long),
    PDBGEN_BASE(UInt32Long),
    PDBGEN_BASE(Int32),
    PDBGEN_BASE(UInt32),
    PDBGEN_BASE(Int64Quad),
    PDBGEN_BASE(UInt64Quad),
    PDBGEN_BASE(Int128Oct),   // __int128: в ядре регистры xmm и области их сохранения
    PDBGEN_BASE(UInt128Oct),
    PDBGEN_BASE(Int64),
    PDBGEN_BASE(UInt64),
    PDBGEN_BASE(Float32),
    PDBGEN_BASE(Float64),
    PDBGEN_BASE(Float80),
    PDBGEN_BASE(Boolean16),
    PDBGEN_BASE(Boolean32),
    PDBGEN_BASE(Boolean64),
    PDBGEN_BASE(Character8),
    PDBGEN_BASE(Character16),
    PDBGEN_BASE(Character32),
    PDBGEN_BASE(HResult),
};
#undef PDBGEN_BASE

llvm::codeview::SimpleTypeKind parseBase(const std::string& name) {
    for (const NamedBase& entry : kBases) {
        if (name == entry.name) {
            return entry.value;
        }
    }
    throw std::runtime_error("pdbgen: неизвестное имя примитивного типа (base): \"" + name + "\"");
}

struct NamedConvention {
    const char* name;
    llvm::codeview::CallingConvention value;
};

#define PDBGEN_CONV(n) {#n, llvm::codeview::CallingConvention::n}
const NamedConvention kConventions[] = {
    PDBGEN_CONV(NearC),
    PDBGEN_CONV(NearPascal),
    PDBGEN_CONV(NearFast),
    PDBGEN_CONV(NearStdCall),
    PDBGEN_CONV(ThisCall),
};
#undef PDBGEN_CONV

llvm::codeview::CallingConvention parseConvention(const std::string& name) {
    for (const NamedConvention& entry : kConventions) {
        if (name == entry.name) {
            return entry.value;
        }
    }
    throw std::runtime_error("pdbgen: неизвестное callingConvention: \"" + name + "\"");
}

// Регистр, от которого считается смещение локальной переменной. Набор зависит от разрядности exe.
llvm::codeview::RegisterId parseRegister(const std::string& name, std::uint8_t pointerSize) {
    using llvm::codeview::RegisterId;
    if (pointerSize == 8) {
        if (name == "RSP") return RegisterId::RSP;
        if (name == "RBP") return RegisterId::RBP;
    } else {
        if (name == "ESP") return RegisterId::ESP;
        if (name == "EBP") return RegisterId::EBP;
    }
    throw std::runtime_error("pdbgen: регистр \"" + name + "\" не подходит для pointerSize = " +
                             std::to_string(pointerSize) + " (нужен RSP/RBP для 8, ESP/EBP для 4)");
}

// Номер типа в TPI по id из Input::types. 0 значит "тип неизвестен", любой другой id обязан быть в types.
llvm::codeview::TypeIndex lookupType(const TPITypes& tpi, std::uint32_t typeId, const std::string& owner) {
    if (typeId == 0) {
        return llvm::codeview::TypeIndex::None();
    }
    auto found = tpi.typeIndices.find(typeId);
    if (found == tpi.typeIndices.end()) {
        throw std::runtime_error("pdbgen: у " + owner + " typeId = " + std::to_string(typeId) +
                                 ", такого id нет в types");
    }
    return found->second;
}

// ---------- проверка входных данных (то, что не проверяет TPI) ----------

void validateInput(const Input& input) {
    if (input.pePath.empty()) {
        throw std::runtime_error("pdbgen: не задан pePath");
    }
    if (input.outPath.empty()) {
        throw std::runtime_error("pdbgen: не задан outPath");
    }
    if (input.pointerSize != 4 && input.pointerSize != 8) {
        throw std::runtime_error("pdbgen: pointerSize должен быть 4 или 8");
    }
    // Правила контракта для типов (v1 и v2): см. src/type_check.cpp.
    checkTypes(input);
    const std::int32_t signatureCount = static_cast<std::int32_t>(input.signatures.size());
    for (std::size_t i = 0; i < input.functions.size(); ++i) {
        const pdbgen::Function& fn = input.functions[i];
        if (fn.name.empty()) {
            throw std::runtime_error("pdbgen: у функции №" + std::to_string(i) + " пустое имя");
        }
        if (fn.signatureIndex < -1 || fn.signatureIndex >= signatureCount) {
            throw std::runtime_error("pdbgen: у функции \"" + fn.name + "\" signatureIndex = " +
                                     std::to_string(fn.signatureIndex) + " вне диапазона (-1.." +
                                     std::to_string(signatureCount - 1) + ")");
        }
        for (std::size_t j = 0; j < fn.locals.size(); ++j) {
            if (fn.locals[j].name.empty()) {
                throw std::runtime_error("pdbgen: у переменной №" + std::to_string(j) + " функции \"" +
                                         fn.name + "\" пустое имя");
            }
        }
    }
    for (std::size_t i = 0; i < input.globals.size(); ++i) {
        if (input.globals[i].name.empty()) {
            throw std::runtime_error("pdbgen: у глобальной переменной №" + std::to_string(i) +
                                     " пустое имя");
        }
    }
}

// Анонимные типы парсер называет __anon_<id> (контракт v2, раздел 2, правило 1).
// Для них S_UDT не пишем: lld тоже не пишет S_UDT для безымянных вложенных структур (эталон demo_structs).
bool isAnonymousName(const std::string& name) {
    return name.rfind("__anon_", 0) == 0;  // имя начинается с "__anon_"
}

}  // namespace

void generate(const Input& input) {
    using namespace llvm;
    using namespace llvm::pdb;

    validateInput(input);

    // Шаг 2. Читаем exe: GUID, Age, таблицу секций.
    PeImage image = takeValue(readPeImage(input.pePath));

    // Шаг 3. Сборщик PDB и служебные потоки 0..4.
    BumpPtrAllocator allocator;
    PDBFileBuilder builder(allocator);
    checkError(builder.initialize(4096));
    for (std::uint32_t i = 0; i < kSpecialStreamCount; ++i) {
        (void)takeValue(builder.getMsfBuilder().addStream(0));
    }
    // Поток 1: GUID и Age.
    checkError(buildInfoStream(builder, image));

    // Шаг 4. Переводим наши структуры в формат.
    std::vector<TypeRequest> typeRequests;
    typeRequests.reserve(input.types.size());
    for (const pdbgen::Type& t : input.types) {
        TypeRequest request;
        request.id = t.id;
        request.kind = parseKind(t.kind);
        if (request.kind == TypeKind::Primitive) {
            request.base = parseBase(t.base);
        }
        request.qualifiers = t.qualifiers;
        request.elementTypeId = t.elementTypeId;
        request.sizeBytes = t.sizeBytes;
        // Контракт v2: поля Struct/Union/Enum. У остальных видов они пустые (проверено в checkTypes).
        request.name = t.name;
        request.uniqueName = t.uniqueName;
        request.incomplete = t.incomplete;
        request.members.reserve(t.members.size());
        for (const pdbgen::Member& m : t.members) {
            StructureMemberRequest member;
            member.name = m.name;
            member.typeId = m.typeId;
            member.offsetBytes = m.offsetBytes;
            member.bitSize = m.bitSize;
            member.bitOffset = m.bitOffset;
            request.members.push_back(std::move(member));
        }
        request.enumerators.reserve(t.enumerators.size());
        for (const pdbgen::Enumerator& e : t.enumerators) {
            request.enumerators.push_back(EnumeratorRequest{e.name, e.value});
        }
        typeRequests.push_back(std::move(request));
    }

    std::vector<FunctionSignatureRequest> signatureRequests;
    signatureRequests.reserve(input.signatures.size());
    for (const pdbgen::Signature& s : input.signatures) {
        FunctionSignatureRequest request;
        request.returnTypeId = s.returnTypeId;
        request.argTypeIds = s.argTypeIds;
        request.callingConvention = parseConvention(s.callingConvention);
        request.variadic = s.variadic;
        signatureRequests.push_back(std::move(request));
    }

    // Шаг 5. Поток TPI. .
    TPITarget target;
    target.pointerSize = input.pointerSize;
    TPITypes tpi = takeValue(generateTPI(builder, allocator, target, typeRequests, signatureRequests));
    if (tpi.functionTypes.size() != input.signatures.size()) {
        throw std::runtime_error("pdbgen: TPI вернул неожиданное число сигнатур");
    }
    builder.getIpiBuilder().setVersionHeader(PdbTpiV80);

    // Шаг 6. Из одного списка функций делаем два: публичные символы и символы функций для DBI.
    std::vector<BulkPublic> publics;
    std::vector<FunctionSymbol> symbols;
    publics.reserve(input.functions.size() + input.globals.size());
    symbols.reserve(input.functions.size());
    // Переменные каждой функции. Вектор заполняется по номеру функции и больше не меняет размер,
    // поэтому ссылки на его элементы (ArrayRef в FunctionSymbol) остаются верными до commit().
    std::vector<std::vector<LocalVariable>> localsPerFunction(input.functions.size());
    for (std::size_t i = 0; i < input.functions.size(); ++i) {
        const pdbgen::Function& fn = input.functions[i];
        auto pos = rvaToSectionOffset(image, fn.rva);
        if (!pos) {
            throw std::runtime_error("pdbgen: функция \"" + fn.name + "\" лежит вне секций exe (rva = " +
                                     std::to_string(fn.rva) + ")");
        }
        // Номер типа берём из списка по номеру сигнатуры. -1 значит "типа нет".
        const codeview::TypeIndex type =
            fn.signatureIndex < 0 ? codeview::TypeIndex::None()
                                  : tpi.functionTypes[static_cast<std::size_t>(fn.signatureIndex)];

        BulkPublic pub;
        pub.Name = fn.name.c_str();  // input живёт до конца generate, то есть дольше commit()
        pub.NameLen = static_cast<std::uint32_t>(fn.name.size());
        pub.Segment = pos->segment;
        pub.Offset = pos->offset;
        pub.setFlags(codeview::PublicSymFlags::Function);
        publics.push_back(pub);

        std::vector<LocalVariable>& locals = localsPerFunction[i];
        locals.reserve(fn.locals.size());
        for (const pdbgen::Local& var : fn.locals) {
            locals.push_back(LocalVariable{StringRef(var.name),
                                           lookupType(tpi, var.typeId, "переменной \"" + var.name +
                                                                           "\" функции \"" + fn.name + "\""),
                                           parseRegister(var.baseRegister, input.pointerSize), var.offset});
        }

        symbols.push_back(
            FunctionSymbol{StringRef(fn.name), pos->segment, pos->offset, fn.size, type, locals});
    }

    // Шаг 6б. То же для глобальных переменных: публичный символ (без флага "функция")
    // и запись S_GDATA32 для DBI.
    std::vector<GlobalVariable> globalSymbols;
    globalSymbols.reserve(input.globals.size());
    for (const pdbgen::Global& var : input.globals) {
        auto pos = rvaToSectionOffset(image, var.rva);
        if (!pos) {
            throw std::runtime_error("pdbgen: переменная \"" + var.name + "\" лежит вне секций exe (rva = " +
                                     std::to_string(var.rva) + ")");
        }
        const codeview::TypeIndex type = lookupType(tpi, var.typeId, "переменной \"" + var.name + "\"");

        BulkPublic pub;
        pub.Name = var.name.c_str();
        pub.NameLen = static_cast<std::uint32_t>(var.name.size());
        pub.Segment = pos->segment;
        pub.Offset = pos->offset;
        pub.setFlags(codeview::PublicSymFlags::None);  // данные, а не функция
        publics.push_back(pub);

        globalSymbols.push_back(GlobalVariable{StringRef(var.name), pos->segment, pos->offset, type});
    }
    builder.getGsiBuilder().addPublicSymbols(std::move(publics));

    // Шаг 6в. Записи S_UDT: для каждой полной struct/union с собственным именем.
    // tpi.typeIndices[id] у полной struct/union указывает на ОПРЕДЕЛЕНИЕ (у неполной — на объявление),
    // поэтому номер берём прямо оттуда. Для enum S_UDT не пишем: lld его тоже не пишет (эталон demo_structs).
    std::vector<UserDefinedType> udts;
    for (const pdbgen::Type& t : input.types) {
        const bool isRecord = t.kind == "Struct" || t.kind == "Union";
        if (!isRecord || t.incomplete || isAnonymousName(t.name)) {
            continue;
        }
        udts.push_back(UserDefinedType{StringRef(t.name), lookupType(tpi, t.id, "типа \"" + t.name + "\"")});
    }

    // Шаг 7. Поток DBI. Имена модуля и исходника строим из имени exe: demo.exe -> demo.obj, demo.c.
    const std::string stem = sys::path::stem(input.pePath).str();
    const std::string moduleName = stem + ".obj";
    const std::string sourceName = stem + ".c";
    const StringRef sources[] = {sourceName};
    DbiInput dbiInput{image, moduleName, sources, allocator, symbols, globalSymbols, udts};
    checkError(buildDbiStream(builder, dbiInput));

    codeview::GUID written{};
    checkError(builder.commit(input.outPath, &written));
}

std::vector<SectionRange> readSectionRanges(const std::string& pePath) {
    const PeImage image = takeValue(readPeImage(pePath));
    std::vector<SectionRange> ranges;
    ranges.reserve(image.sections.size());
    // Те же поля, что в rvaToSectionOffset (section_lookup.hpp): VirtualAddress и VirtualSize.
    for (const llvm::object::coff_section& section : image.sections) {
        ranges.push_back(SectionRange{section.VirtualAddress, section.VirtualSize});
    }
    return ranges;
}

}  // namespace pdbgen
