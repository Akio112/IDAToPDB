#pragma once
#include "llvm/DebugInfo/CodeView/TypeIndex.h"
#include "llvm/DebugInfo/CodeView/CodeView.h"
#include "llvm/DebugInfo/PDB/Native/PDBFileBuilder.h"
#include "llvm/Support/Allocator.h"
#include "llvm/Support/Error.h"
#include <cstdint>
#include <unordered_map>
#include <vector>
#include <string>

using TypeId = uint32_t;
enum class TypeKind : uint8_t {
    Primitive=0, Pointer=1, LValueReference=2, RValueReference=3,
    Array=4, Structure=5, Modified=6, Union=7, Enum=8
};
enum class TypeQualifier : uint16_t {
    None=0, Const=1<<0, Volatile=1<<1, Unaligned=1<<2, Restrict=1<<3
};
using TypeQualifiers = uint16_t;
constexpr TypeQualifiers operator|(TypeQualifier a, TypeQualifier b) {
    return static_cast<TypeQualifiers>(a) | static_cast<TypeQualifiers>(b);
}
constexpr TypeQualifiers operator|(TypeQualifiers a, TypeQualifier b) {
    return a | static_cast<TypeQualifiers>(b);
}
constexpr bool hasQualifier(TypeQualifiers flags, TypeQualifier q) {
    return (flags & static_cast<TypeQualifiers>(q)) != 0;
}
struct FunctionSignatureRequest {
    TypeId returnTypeId=0;
    std::vector<TypeId> argTypeIds;
    llvm::codeview::CallingConvention callingConvention=llvm::codeview::CallingConvention::NearC;
    bool variadic=false;
};
struct StructureMemberRequest {
    std::string name;
    TypeId typeId=0;
    uint64_t offsetBytes=0;
    uint8_t bitSize=0;
    uint8_t bitOffset=0;
    bool isStatic=false;
};
struct EnumeratorRequest {
    std::string name;
    int64_t value=0;
};
struct StaticMethodRequest {
    std::string name;
    FunctionSignatureRequest signature;
};
struct TypeRequest {
    TypeId id=0;
    TypeKind kind=TypeKind::Primitive;
    llvm::codeview::SimpleTypeKind base=llvm::codeview::SimpleTypeKind::None;
    TypeQualifiers qualifiers=0;
    TypeId elementTypeId=0;
    uint64_t sizeBytes=0;
    std::string name;
    std::string uniqueName;
    std::vector<StructureMemberRequest> members;
    bool incomplete=false;
    std::vector<EnumeratorRequest> enumerators;
    std::vector<StaticMethodRequest> staticMethods;
};
struct TPITypes {
    std::unordered_map<TypeId,llvm::codeview::TypeIndex> typeIndices;
    std::vector<llvm::codeview::TypeIndex> functionTypes;
    std::unordered_map<TypeId,std::vector<llvm::codeview::TypeIndex>> staticMethodTypes;
};
struct TPITarget { uint8_t pointerSize=8; };
llvm::Expected<TPITypes> generateTPI(
    llvm::pdb::PDBFileBuilder &PdbBuilder, llvm::BumpPtrAllocator &Allocator,
    const TPITarget &Target, const std::vector<TypeRequest> &RequestedTypes,
    const std::vector<FunctionSignatureRequest> &RequestedFunctions);
