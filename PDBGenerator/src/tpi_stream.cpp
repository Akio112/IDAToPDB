
#include "tpi_stream.hpp"

#include <algorithm>
#include <optional>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <string>
#include <system_error>
#include <unordered_map>
#include <utility>
#include <vector>
#include <unordered_set>

#include "llvm/DebugInfo/CodeView/ContinuationRecordBuilder.h"
#include "llvm/ADT/ArrayRef.h"
#include "llvm/DebugInfo/CodeView/AppendingTypeTableBuilder.h"
#include "llvm/DebugInfo/CodeView/CVRecord.h"
#include "llvm/DebugInfo/CodeView/TypeRecord.h"
#include "llvm/DebugInfo/PDB/Native/TpiHashing.h"
#include "llvm/DebugInfo/PDB/Native/TpiStreamBuilder.h"

using namespace llvm;
using namespace llvm::codeview;

namespace {

constexpr unsigned MaxTypeDepth = 64;
constexpr TypeQualifiers KnownQualifiers =
    static_cast<TypeQualifiers>(TypeQualifier::Const) |
    static_cast<TypeQualifiers>(TypeQualifier::Volatile) |
    static_cast<TypeQualifiers>(TypeQualifier::Unaligned) |
    static_cast<TypeQualifiers>(TypeQualifier::Restrict);
using TypeLookup =
    std::unordered_map<TypeId, const TypeRequest *>;

Error typeError(const std::string &message) {
    return createStringError(
        std::errc::invalid_argument,
        "%s",
        message.c_str()
    );
}
bool isReference(TypeKind kind) {
    return kind == TypeKind::LValueReference ||
           kind == TypeKind::RValueReference;
}
bool isPointerLike(TypeKind kind) {
    return kind == TypeKind::Pointer ||
           isReference(kind);
}
bool isVoid(const TypeRequest &type) {
    return type.kind == TypeKind::Primitive &&
           type.base == SimpleTypeKind::Void;
}

ModifierOptions modifierOptions(TypeQualifiers qualifiers) {
    ModifierOptions options = ModifierOptions::None;
    if (hasQualifier(qualifiers, TypeQualifier::Const))
        options |= ModifierOptions::Const;
    if (hasQualifier(qualifiers, TypeQualifier::Volatile))
        options |= ModifierOptions::Volatile;
    if (hasQualifier(qualifiers, TypeQualifier::Unaligned))
        options |= ModifierOptions::Unaligned;
    return options;
}

PointerOptions pointerOptions(TypeQualifiers qualifiers) {
    PointerOptions options = PointerOptions::None;
    if (hasQualifier(qualifiers, TypeQualifier::Const))
        options |= PointerOptions::Const;
    if (hasQualifier(qualifiers, TypeQualifier::Volatile))
        options |= PointerOptions::Volatile;
    if (hasQualifier(qualifiers, TypeQualifier::Unaligned))
        options |= PointerOptions::Unaligned;
    if (hasQualifier(qualifiers, TypeQualifier::Restrict))
        options |= PointerOptions::Restrict;
    return options;
}

bool isAggregate(TypeKind kind) {
    return kind == TypeKind::Structure || kind == TypeKind::Union;
}
bool isTag(TypeKind kind) { return isAggregate(kind) || kind == TypeKind::Enum; }
std::string structureUniqueName(const TypeRequest &type) {
    return type.uniqueName.empty() ? type.name + "$" + std::to_string(type.id) : type.uniqueName;
}
struct PrimitiveInfo { uint64_t size; bool integral; bool unsignedValue; };
std::optional<PrimitiveInfo> primitiveInfo(SimpleTypeKind kind) {
    using PrimitiveKind = SimpleTypeKind;
    switch (kind) {
    case PrimitiveKind::Void: return PrimitiveInfo{0,false,false};
    case PrimitiveKind::SignedCharacter: case PrimitiveKind::SByte: case PrimitiveKind::NarrowCharacter: return PrimitiveInfo{1,true,false};
    case PrimitiveKind::UnsignedCharacter: case PrimitiveKind::Byte: case PrimitiveKind::Character8: case PrimitiveKind::Boolean8: return PrimitiveInfo{1,true,true};
    case PrimitiveKind::Int16: case PrimitiveKind::Int16Short: return PrimitiveInfo{2,true,false};
    case PrimitiveKind::UInt16: case PrimitiveKind::UInt16Short: case PrimitiveKind::WideCharacter: case PrimitiveKind::Character16: case PrimitiveKind::Boolean16: return PrimitiveInfo{2,true,true};
    case PrimitiveKind::Int32: case PrimitiveKind::Int32Long: return PrimitiveInfo{4,true,false};
    case PrimitiveKind::UInt32: case PrimitiveKind::UInt32Long: case PrimitiveKind::Character32: case PrimitiveKind::Boolean32: return PrimitiveInfo{4,true,true};
    case PrimitiveKind::Int64: case PrimitiveKind::Int64Quad: return PrimitiveInfo{8,true,false};
    case PrimitiveKind::UInt64: case PrimitiveKind::UInt64Quad: case PrimitiveKind::Boolean64: return PrimitiveInfo{8,true,true};
    case PrimitiveKind::Int128: case PrimitiveKind::Int128Oct: return PrimitiveInfo{16,true,false};
    case PrimitiveKind::UInt128: case PrimitiveKind::UInt128Oct: case PrimitiveKind::Boolean128: return PrimitiveInfo{16,true,true};
    case PrimitiveKind::Float16: return PrimitiveInfo{2,false,false};
    case PrimitiveKind::HResult: case PrimitiveKind::Float32: case PrimitiveKind::Float32PartialPrecision: case PrimitiveKind::Complex16: return PrimitiveInfo{4,false,false};
    case PrimitiveKind::Float48: return PrimitiveInfo{6,false,false};
    case PrimitiveKind::Float64: case PrimitiveKind::Complex32: case PrimitiveKind::Complex32PartialPrecision: return PrimitiveInfo{8,false,false};
    case PrimitiveKind::Float80: return PrimitiveInfo{10,false,false};
    case PrimitiveKind::Complex48: return PrimitiveInfo{12,false,false};
    case PrimitiveKind::Float128: case PrimitiveKind::Complex64: return PrimitiveInfo{16,false,false};
    case PrimitiveKind::Complex80: return PrimitiveInfo{20,false,false};
    case PrimitiveKind::Complex128: return PrimitiveInfo{32,false,false};
    default: return std::nullopt;
    }
}
bool validName(const std::string &name) {
    return !name.empty() && name.size() <= 30000 && name.find('\0') == std::string::npos;
}
Error validateTypeRequest(const TypeRequest &type) {
    auto invalidType = [&](const std::string &reason) { return typeError("TypeId " + std::to_string(type.id) + " (" + type.name + "): " + reason); };
    if ((type.qualifiers & ~KnownQualifiers) != 0) {
        return invalidType("Unknown qualifier bits");
    }
    if (!isTag(type.kind) && (!type.name.empty() || !type.uniqueName.empty() || type.incomplete)) {
        return invalidType("Unexpected name, uniqueName or incomplete flag for non-tag type");
    }
    if (!isAggregate(type.kind) && (!type.members.empty() || !type.staticMethods.empty())) {
        return invalidType("Members or static methods require Structure or Union");
    }
    if (type.kind != TypeKind::Enum && !type.enumerators.empty()) {
        return invalidType("Enumerators require Enum");
    }
    if (type.kind != TypeKind::Primitive && type.base != SimpleTypeKind::None) {
        return invalidType("Non-primitive type must have base None");
    }
    if (isTag(type.kind) && (!validName(type.name) || (!type.uniqueName.empty() && !validName(type.uniqueName)) || type.qualifiers)) {
        return invalidType("Invalid tag name, uniqueName or direct qualifiers; use Modified");
    }
    if (isPointerLike(type.kind)) {
        if (!type.elementTypeId || type.sizeBytes || (isReference(type.kind) && type.qualifiers)) {
            return invalidType("Pointer/reference requires elementTypeId, zero sizeBytes and no reference qualifiers");
        }
        return Error::success();
    }
    switch (type.kind) {
    case TypeKind::Primitive:
        if (!primitiveInfo(type.base) || type.elementTypeId || type.sizeBytes || hasQualifier(type.qualifiers,TypeQualifier::Restrict)) {
            return invalidType("Unsupported primitive, unexpected elementTypeId/sizeBytes or restrict qualifier");
        }
        break;
    case TypeKind::Array:
        if (!type.elementTypeId || !type.sizeBytes || type.qualifiers) {
            return invalidType("Array requires elementTypeId, positive sizeBytes and no qualifiers");
        }
        break;
    case TypeKind::Modified:
        if (!type.elementTypeId || type.sizeBytes || !type.qualifiers || hasQualifier(type.qualifiers,TypeQualifier::Restrict)) {
            return invalidType("Modified requires elementTypeId, nonzero qualifiers, zero sizeBytes and no restrict");
        }
        break;
    case TypeKind::Structure: case TypeKind::Union:
        if (type.elementTypeId || (type.incomplete ? (type.sizeBytes || !type.members.empty() || !type.staticMethods.empty()) : !type.sizeBytes)) {
            return invalidType("Aggregate requires zero elementTypeId and consistent size/completeness metadata");
        }
        if (type.members.size() > 65535 || type.staticMethods.size() > 65535 - type.members.size()) {
            return invalidType("Aggregate member and method count exceeds 65535");
        }
        break;
    case TypeKind::Enum:
        if (!type.elementTypeId || type.sizeBytes || type.incomplete || type.enumerators.size() > 65535) {
            return invalidType("Enum requires underlying type, zero sizeBytes, complete definition and at most 65535 enumerators");
        }
        break;
    default: return invalidType("Unsupported TypeKind");
    }
    return Error::success();
}
Expected<TypeLookup> buildTypeLookup(const std::vector<TypeRequest> &types) {
    TypeLookup result;
    result.reserve(types.size());
    for (const auto &type : types) {
        if (!type.id || !result.emplace(type.id,&type).second) {
            return typeError("Invalid or duplicate TypeId " + std::to_string(type.id));
        }
        if (auto error=validateTypeRequest(type)) {
            return std::move(error);
        }
    }
    return result;
}
Expected<uint64_t> getTypeSize(TypeId id, const TypeLookup &types, const TPITarget &target, unsigned depth=0) {
    if (depth >= MaxTypeDepth || !types.count(id)) {
        return typeError("Invalid size dependency " + std::to_string(id));
    }
    const auto &type=*types.at(id);
    if (isPointerLike(type.kind)) {
        return uint64_t(target.pointerSize);
    }
    if (type.incomplete) {
        return typeError("Incomplete type used by value: " + type.name);
    }
    switch (type.kind) {
    case TypeKind::Primitive: return primitiveInfo(type.base)->size;
    case TypeKind::Array: case TypeKind::Structure: case TypeKind::Union: return type.sizeBytes;
    case TypeKind::Modified: case TypeKind::Enum: return getTypeSize(type.elementTypeId,types,target,depth+1);
    default: return typeError("Unknown size");
    }
}
Error validateValueDependencies(TypeId id, const TypeLookup &types, std::unordered_set<TypeId> &visiting, std::unordered_set<TypeId> &visited, unsigned depth=0) {
    if (visited.count(id)) {
        return Error::success();
    }
    if (depth >= MaxTypeDepth || !types.count(id) || !visiting.insert(id).second) {
        return typeError("Invalid or cyclic by-value dependency " + std::to_string(id));
    }
    const auto &type=*types.at(id);
    if (isAggregate(type.kind)) {
        for (const auto &member:type.members) if (!member.isStatic) {
            if (auto error=validateValueDependencies(member.typeId,types,visiting,visited,depth+1)) {
                return error;
            }
        }
    } else if (type.kind==TypeKind::Array || type.kind==TypeKind::Modified || type.kind==TypeKind::Enum) {
        if (auto error=validateValueDependencies(type.elementTypeId,types,visiting,visited,depth+1)) {
            return error;
        }
    }
    visiting.erase(id); visited.insert(id);
    return Error::success();
}
Error validateFunction(const FunctionSignatureRequest &signature,const TypeLookup &types,const TPITarget &target) {
    if (!types.count(signature.returnTypeId) || types.at(signature.returnTypeId)->kind==TypeKind::Array) {
        return typeError("Invalid function return TypeId " + std::to_string(signature.returnTypeId) + ": missing type or array return");
    }
    auto returnSize=getTypeSize(signature.returnTypeId,types,target);
    if (!returnSize) {
        return returnSize.takeError();
    }
    if (signature.argTypeIds.size() + size_t(signature.variadic) > 16000) {
        return typeError("Too many arguments for LF_ARGLIST");
    }
    for (auto argumentId:signature.argTypeIds) {
        auto argumentSize=getTypeSize(argumentId,types,target);
        if (!argumentSize) {
            return argumentSize.takeError();
        }
        if (!*argumentSize) {
            return typeError("Void function argument TypeId " + std::to_string(argumentId));
        }
    }
    return Error::success();
}
struct FieldRange { uint64_t start,end; unsigned bitStart,bitEnd; bool bits; };
Error validateStructureDependencies(const TypeLookup &types,const TPITarget &target) {
    std::unordered_set<TypeId> visiting,visited;
    std::unordered_set<std::string> uniqueNames,names;
    for (const auto &entry:types) {
        const auto &type=*entry.second;
        if (isTag(type.kind) && (!names.insert(type.name).second || !uniqueNames.insert(structureUniqueName(type)).second)) {
            return typeError("Duplicate tag name: " + type.name);
        }
        if (type.elementTypeId) {
            if (!types.count(type.elementTypeId)) {
                return typeError("TypeId " + std::to_string(type.id) + " references missing elementTypeId " + std::to_string(type.elementTypeId));
            }
            const auto &child=*types.at(type.elementTypeId);
            if (isReference(child.kind) || ((type.kind==TypeKind::Array || isReference(type.kind)) && isVoid(child))) {
                return typeError("Invalid element relationship: TypeId " + std::to_string(type.id) + " references TypeId " + std::to_string(type.elementTypeId));
            }
            if (type.kind==TypeKind::Modified && !isTag(child.kind)) {
                return typeError("Modified must reference a tag");
            }
            if (type.kind==TypeKind::Enum) {
                auto primitive=primitiveInfo(child.base);
                if (child.kind!=TypeKind::Primitive || child.qualifiers || !primitive || !primitive->integral) {
                    return typeError("Enum " + type.name + " (TypeId " + std::to_string(type.id) + ") requires an unqualified integral primitive underlying type; got TypeId " + std::to_string(type.elementTypeId));
                }
                std::unordered_set<std::string> enumeratorNames;
                for (const auto &enumerator:type.enumerators) {
                    if (!validName(enumerator.name) || !enumeratorNames.insert(enumerator.name).second) {
                        return typeError("Invalid enumerator in " + type.name);
                    }
                    unsigned bits=unsigned(primitive->size*8);
                    if (primitive->unsignedValue) {
                        if (enumerator.value<0 || (bits<64 && uint64_t(enumerator.value)>((uint64_t(1)<<bits)-1))) {
                            return typeError("Enumerator out of range: " + enumerator.name);
                        }
                    } else if (bits<64 && (enumerator.value<-(int64_t(1)<<(bits-1)) || enumerator.value>((int64_t(1)<<(bits-1))-1))) return typeError("Enumerator out of range: " + enumerator.name);
                }
            }
        }
        if (auto error=validateValueDependencies(type.id,types,visiting,visited)) {
            return error;
        }
    }
    for (const auto &entry:types) {
        const auto &type=*entry.second;
        if (type.kind==TypeKind::Array) {
            auto fieldSize=getTypeSize(type.elementTypeId,types,target);
            if (!fieldSize) {
                return fieldSize.takeError();
            }
            if (!*fieldSize || type.sizeBytes % *fieldSize) {
                return typeError("Invalid array size at ID " + std::to_string(type.id));
            }
        }
        if (!isAggregate(type.kind)) continue;
        std::vector<FieldRange> ranges;
        std::unordered_set<std::string> memberNames;
        for (const auto &member:type.members) {
            auto invalidMember=[&](const std::string &reason) { return typeError(type.name + " (" + std::to_string(type.id) + ")::" + member.name + ": " + reason); };
            if (!validName(member.name) || !memberNames.insert(member.name).second || !types.count(member.typeId)) {
                return invalidMember("Invalid or duplicate member name, or missing field TypeId " + std::to_string(member.typeId));
            }
            const auto &child=*types.at(member.typeId);
            if (isVoid(child)) {
                return invalidMember("Void field");
            }
            if (member.isStatic) {
                if (member.offsetBytes || member.bitSize || member.bitOffset) {
                    return invalidMember("Static field has layout metadata");
                }
                continue;
            }
            auto fieldSize=getTypeSize(member.typeId,types,target);
            if (!fieldSize) {
                return fieldSize.takeError();
            }
            if (!*fieldSize || member.offsetBytes>type.sizeBytes || *fieldSize>type.sizeBytes-member.offsetBytes) {
                return invalidMember("Field offset " + std::to_string(member.offsetBytes) + ", size " + std::to_string(*fieldSize) + " exceeds object size " + std::to_string(type.sizeBytes));
            }
            if (type.kind==TypeKind::Union && member.offsetBytes) {
                return invalidMember("Nonzero union offset");
            }
            if (member.bitSize) {
                auto primitive=primitiveInfo(child.base);
                if (child.kind!=TypeKind::Primitive || !primitive || !primitive->integral || unsigned(member.bitOffset)+member.bitSize>primitive->size*8) {
                    return invalidMember("Bit field requires integral primitive storage and valid bit range: offset " + std::to_string(member.bitOffset) + ", width " + std::to_string(member.bitSize));
                }
            } else if (member.bitOffset) return invalidMember("Unexpected bit offset");
            ranges.push_back({member.offsetBytes,member.offsetBytes+*fieldSize,member.bitOffset,unsigned(member.bitOffset)+member.bitSize,member.bitSize!=0});
        }
        if (type.kind==TypeKind::Structure) {
            std::sort(ranges.begin(),ranges.end(),[](const auto &previous,const auto &current){return previous.start<current.start || (previous.start==current.start && previous.bitStart<current.bitStart);});
            for (size_t rangeIndex=1;rangeIndex<ranges.size();++rangeIndex) {
                const auto &previous=ranges[rangeIndex-1],&current=ranges[rangeIndex];
                if (current.start<previous.end && !(previous.bits && current.bits && previous.start==current.start && previous.end==current.end && previous.bitEnd<=current.bitStart)) {
                    return typeError("Overlapping fields in " + type.name + " (TypeId " + std::to_string(type.id) + ") at offsets " + std::to_string(previous.start) + " and " + std::to_string(current.start));
                }
            }
        }
        for (const auto &member:type.staticMethods) {
            if (!validName(member.name)) {
                return typeError("Invalid static method name in " + type.name + " (TypeId " + std::to_string(type.id) + "): " + member.name);
            }
            if (memberNames.count(member.name)) {
                return typeError("Static method conflicts with data member: " + type.name + "::" + member.name);
            }
            if (auto error=validateFunction(member.signature,types,target)) {
                return error;
            }
        }
    }
    return Error::success();
}

class TypeResolver {
public:
    TypeResolver(
        const TPITarget &target,
        const TypeLookup &types,
        AppendingTypeTableBuilder &table,
        TPITypes &result)
        : target_(target),
          types_(types),
          table_(table),
          result_(result) {}

    Error createForwardDeclarations(
        const std::vector<TypeRequest> &requestedTypes) {
        for (const TypeRequest &type : requestedTypes) {
            if (!isAggregate(type.kind)) {
                continue;
            }
            const std::string uniqueName =
                structureUniqueName(type);
            auto options = ClassOptions::ForwardReference | ClassOptions::HasUniqueName;
            TypeIndex index;
            if (type.kind == TypeKind::Union) {
                UnionRecord record(0, options, TypeIndex::None(), 0, type.name, uniqueName);
                index = table_.writeLeafType(record);
            } else {
                ClassRecord record(TypeRecordKind::Struct, 0, options,
                    TypeIndex::None(), TypeIndex::None(), TypeIndex::None(), 0, type.name, uniqueName);
                index = table_.writeLeafType(record);
            }
            forwardIndices_.emplace(type.id, index);
        }
        return Error::success();
    }

    Expected<TypeIndex> resolve(
        TypeId id,
        unsigned depth = 0) {
        auto cached = result_.typeIndices.find(id);
        if (cached != result_.typeIndices.end()) {
            return cached->second;
        }
        if (depth >= MaxTypeDepth) {
            return typeError("Type nesting is too deep");
        }
        auto it = types_.find(id);
        if (it == types_.end()) {
            return typeError(
                "Unknown type ID " +
                std::to_string(id)
            );
        }
        if (states_[id] == State::Visiting) {
            return typeError(
                "Cyclic type dependency at ID " +
                std::to_string(id)
            );
        }
        states_[id] = State::Visiting;
        auto index = createType(*it->second, depth);
        if (!index) {
            states_.erase(id);
            return index.takeError();
        }
        result_.typeIndices.emplace(id, *index);
        states_[id] = State::Done;
        return *index;
    }
private:
    enum class State : uint8_t {
        Visiting = 1,
        Done = 2
    };
    Expected<TypeIndex> resolveDependency(
        TypeId id,
        unsigned depth) {
        auto forward = forwardIndices_.find(id);
        if (forward != forwardIndices_.end()) {
            return forward->second;
        }
        return resolve(id, depth);
    }

    Expected<TypeIndex> createType(
        const TypeRequest &type,
        unsigned depth) {
        if (type.kind == TypeKind::Primitive) {
            return createPrimitive(type);
        }
        if (isAggregate(type.kind)) {
            if (type.incomplete) {
                return forwardIndices_.at(type.id);
            }
            return createStructure(type, depth);
        }
        if (type.kind == TypeKind::Enum) {
            return createEnum(type, depth);
        }
        auto child = types_.find(type.elementTypeId);
        if (child == types_.end()) {
            return typeError(
                "Unknown elementTypeId " +
                std::to_string(type.elementTypeId)
            );
        }
        auto elementIndex = resolveDependency(
            type.elementTypeId,
            depth + 1
        );
        if (!elementIndex) {
            return elementIndex.takeError();
        }
        if (isPointerLike(type.kind)) {
            return createPointerOrReference(
                type,
                *elementIndex
            );
        }
        if (type.kind == TypeKind::Array) {
            return createArray(
                type,
                *elementIndex
            );
        }
        if (type.kind == TypeKind::Modified) {
            return createModified(
                type,
                *elementIndex
            );
        }
        return typeError("Unsupported TypeKind");
    }

    TypeIndex createPrimitive(
        const TypeRequest &type) {
        TypeIndex index(type.base);
        ModifierOptions options =
            modifierOptions(type.qualifiers);
        if (options != ModifierOptions::None) {
            ModifierRecord modifier(index, options);
            index = table_.writeLeafType(modifier);
        }
        return index;
    }

    TypeIndex createPointerOrReference(
        const TypeRequest &type,
        TypeIndex elementIndex) {
        const PointerKind kind =
            target_.pointerSize == 8
                ? PointerKind::Near64
                : PointerKind::Near32;
        PointerMode mode = PointerMode::Pointer;
        if (type.kind == TypeKind::LValueReference) {
            mode = PointerMode::LValueReference;
        }
        else if (type.kind == TypeKind::RValueReference) {
            mode = PointerMode::RValueReference;
        }
        PointerRecord pointer(
            elementIndex,
            kind,
            mode,
            pointerOptions(type.qualifiers),
            target_.pointerSize
        );
        return table_.writeLeafType(pointer);
    }
    TypeIndex createArray(
        const TypeRequest &type,
        TypeIndex elementIndex) {
        ArrayRecord array(
            elementIndex,
            TypeIndex(SimpleTypeKind::UInt32),
            type.sizeBytes,
            ""
        );
        return table_.writeLeafType(array);
    }

    TypeIndex createModified(
        const TypeRequest &type,
        TypeIndex elementIndex) {
        ModifierRecord modifier(
            elementIndex,
            modifierOptions(type.qualifiers)
        );
        return table_.writeLeafType(modifier);
    }

    Expected<TypeIndex> createEnum(const TypeRequest &type, unsigned depth) {
        auto underlyingIndex = resolve(type.elementTypeId, depth + 1);
        if (!underlyingIndex) {
            return underlyingIndex.takeError();
        }
        auto underlyingInfo = *primitiveInfo(types_.at(type.elementTypeId)->base);
        TypeIndex fieldList = TypeIndex::None();
        if (!type.enumerators.empty()) {
            ContinuationRecordBuilder fields;
            fields.begin(ContinuationRecordKind::FieldList);
            for (const auto &enumerator : type.enumerators) {
                APSInt value(APInt(64, static_cast<uint64_t>(enumerator.value)), underlyingInfo.unsignedValue);
                EnumeratorRecord item(MemberAccess::Public, value, enumerator.name);
                fields.writeMemberType(item);
            }
            fieldList = table_.insertRecord(fields);
        }
        const auto uniqueName = structureUniqueName(type);
        EnumRecord record(static_cast<uint16_t>(type.enumerators.size()),
            ClassOptions::HasUniqueName, fieldList, type.name, uniqueName, *underlyingIndex);
        return table_.writeLeafType(record);
    }

    Expected<TypeIndex> createStaticMethod(const TypeRequest &owner,
        const StaticMethodRequest &method, unsigned depth) {
        const auto &signature = method.signature;
        auto returnIndex = resolveDependency(signature.returnTypeId, depth + 1);
        if (!returnIndex) {
            return returnIndex.takeError();
        }
        std::vector<TypeIndex> argumentIndices;
        for (auto id : signature.argTypeIds) {
            auto index = resolveDependency(id, depth + 1);
            if (!index) {
                return index.takeError();
            }
            argumentIndices.push_back(*index);
        }
        if (signature.variadic) argumentIndices.push_back(TypeIndex::None());
        ArgListRecord argumentList(TypeRecordKind::ArgList, argumentIndices);
        auto argumentListIndex = table_.writeLeafType(argumentList);
        MemberFunctionRecord record(*returnIndex, forwardIndices_.at(owner.id),
            TypeIndex::None(), signature.callingConvention, FunctionOptions::None,
            static_cast<uint16_t>(argumentIndices.size()), argumentListIndex, 0);
        return table_.writeLeafType(record);
    }

    Expected<TypeIndex> createStructure(const TypeRequest &type, unsigned depth) {
        TypeIndex fieldListIndex = TypeIndex::None();
        if (!type.members.empty() || !type.staticMethods.empty()) {
            ContinuationRecordBuilder fields;
            fields.begin(ContinuationRecordKind::FieldList);
            for (const auto &member : type.members) {
                auto memberIndex = resolveDependency(member.typeId, depth + 1);
                if (!memberIndex) {
                    return memberIndex.takeError();
                }
                TypeIndex index = *memberIndex;
                if (member.isStatic) {
                    StaticDataMemberRecord field(MemberAccess::Public, index, member.name);
                    fields.writeMemberType(field);
                } else {
                    if (member.bitSize) {
                        BitFieldRecord bit(index, member.bitSize, member.bitOffset);
                        index = table_.writeLeafType(bit);
                    }
                    DataMemberRecord field(MemberAccess::Public, index, member.offsetBytes, member.name);
                    fields.writeMemberType(field);
                }
            }
            for (const auto &method : type.staticMethods) {
                auto index = createStaticMethod(type, method, depth);
                if (!index) {
                    return index.takeError();
                }
                result_.staticMethodTypes[type.id].push_back(*index);
                OneMethodRecord field(*index, MemberAccess::Public, MethodKind::Static,
                    MethodOptions::None, 0, method.name);
                fields.writeMemberType(field);
            }
            fieldListIndex = table_.insertRecord(fields);
        }
        const auto uniqueName = structureUniqueName(type);
        auto count = static_cast<uint16_t>(type.members.size() + type.staticMethods.size());
        if (type.kind == TypeKind::Union) {
            UnionRecord record(count, ClassOptions::HasUniqueName, fieldListIndex,
                type.sizeBytes, type.name, uniqueName);
            return table_.writeLeafType(record);
        }
        ClassRecord record(TypeRecordKind::Struct, count, ClassOptions::HasUniqueName,
            fieldListIndex, TypeIndex::None(), TypeIndex::None(), type.sizeBytes,
            type.name, uniqueName);
        return table_.writeLeafType(record);
    }
    const TPITarget &target_;
    const TypeLookup &types_;
    AppendingTypeTableBuilder &table_;
    TPITypes &result_;
    std::unordered_map<TypeId, State> states_;
    std::unordered_map<TypeId, TypeIndex> forwardIndices_;
};

Expected<std::vector<TypeIndex>> resolveArguments(
    const FunctionSignatureRequest &func,
    TypeResolver &resolver) {
    std::vector<TypeIndex> indices;
    indices.reserve(
        func.argTypeIds.size() +
        static_cast<size_t>(func.variadic)
    );
    for (TypeId id : func.argTypeIds) {
        auto index = resolver.resolve(id);
        if (!index) {
            return index.takeError();
        }
        indices.push_back(*index);
    }

    if (func.variadic) {
        indices.push_back(TypeIndex::None());
    }
    return indices;
}

Expected<TypeIndex> createFunctionSignature(
    const FunctionSignatureRequest &func,
    TypeResolver &resolver,
    AppendingTypeTableBuilder &table) {
    auto returnIndex = resolver.resolve(
        func.returnTypeId
    );
    if (!returnIndex) {
        return returnIndex.takeError();
    }
    auto args = resolveArguments(func, resolver);
    if (!args) {
        return args.takeError();
    }
    ArgListRecord argList(
        TypeRecordKind::ArgList,
        *args
    );
    TypeIndex argListIndex =
        table.writeLeafType(argList);

    ProcedureRecord procedure(
        *returnIndex,
        func.callingConvention,
        FunctionOptions::None,
        static_cast<uint16_t>(args->size()),
        argListIndex
    );
    return table.writeLeafType(procedure);
}

Error writeTpiRecords(
    pdb::PDBFileBuilder &pdbBuilder,
    AppendingTypeTableBuilder &table) {
    auto &tpiBuilder =
        pdbBuilder.getTpiBuilder();
    for (ArrayRef<uint8_t> bytes : table.records()) {
        auto hash = pdb::hashTypeRecord(
            CVType(bytes)
        );
        if (!hash) {
            return hash.takeError();
        }
        tpiBuilder.addTypeRecord(bytes, *hash);
    }
    return Error::success();
}
}

Expected<TPITypes> generateTPI(
    pdb::PDBFileBuilder &PdbBuilder,
    BumpPtrAllocator &Allocator,
    const TPITarget &Target,
    const std::vector<TypeRequest> &RequestedTypes,
    const std::vector<FunctionSignatureRequest>
        &RequestedFunctions) {
    if (Target.pointerSize != 4 &&
        Target.pointerSize != 8) {
        return typeError(
            "Target pointer size must be 4 or 8 bytes"
        );
    }
    auto types = buildTypeLookup(RequestedTypes);
    if (!types) {
        return types.takeError();
    }
    if (Error err = validateStructureDependencies(*types, Target)) {
        return err;
    }
    for (const FunctionSignatureRequest &func :
         RequestedFunctions) {
        if (Error err = validateFunction(func, *types, Target)) {
            return err;
        }
    }
    AppendingTypeTableBuilder table(Allocator);
    TPITypes result{};

    result.typeIndices.reserve(
        RequestedTypes.size()
    );
    result.functionTypes.reserve(
        RequestedFunctions.size()
    );
    TypeResolver resolver(
        Target,
        *types,
        table,
        result
    );
    if (Error err = resolver.createForwardDeclarations(
            RequestedTypes)) {
        return err;
    }
    for (const TypeRequest &type : RequestedTypes) {
        if (isAggregate(type.kind)) {
            continue;
        }
        auto index = resolver.resolve(type.id);
        if (!index) {
            return index.takeError();
        }
    }
    for (const TypeRequest &type : RequestedTypes) {
        if (!isAggregate(type.kind)) {
            continue;
        }
        auto index = resolver.resolve(type.id);
        if (!index) {
            return index.takeError();
        }
    }
    for (const FunctionSignatureRequest &func :
         RequestedFunctions) {
        auto index = createFunctionSignature(
            func,
            resolver,
            table
        );
        if (!index) {
            return index.takeError();
        }
        result.functionTypes.push_back(*index);
    }
    if (Error err = writeTpiRecords(PdbBuilder, table)) {
        return err;
    }
    return result;
}
