# -*- coding: utf-8 -*-
"""
IDAPython: сбор функций и типов из IDB для генератора PDB.

Данные возвращаются как обычные Python-объекты (dict / list / str / int / bool),
чтобы их можно было передать напрямую в C++-обёртку (pybind11 и т.п.).
JSON нигде не нужен — он используется только для отладочного дампа.

Точка входа для кода-обёртки:  collect() -> (type_contract, functions_export, diagnostics)

1) type_contract — контракт типов и сигнатур (version 2):
   {
     "version": 2,
     "pointerSize": 8,
     "types": [
       {"id": 1, "kind": "Primitive", "base": "Int32", "qualifiers": 0},
       {"id": 2, "kind": "Pointer", "elementTypeId": 1, "qualifiers": 0},
       {"id": 3, "kind": "LValueReference", "elementTypeId": 1},
       {"id": 4, "kind": "RValueReference", "elementTypeId": 1},
       {"id": 5, "kind": "Array", "elementTypeId": 1, "arrayCount": 10, "sizeBytes": 40},
       {"id": 6, "kind": "Struct", "name": "Point", "sizeBytes": 4,
        "members": [{"name": "x", "typeId": 1, "offsetBytes": 0}]},
       {"id": 7, "kind": "Modified", "elementTypeId": 6, "qualifiers": 1},
     ],
     "functions": [   # уникальные сигнатуры, без ID, порядок значим
       {"returnTypeId": 1, "argTypeIds": [2, 1], "callingConvention": "NearC", "variadic": False},
     ],
   }

2) functions_export — функции и глобальные переменные бинаря:
   {
     "image_base": 0x140000000,
     "functions": [
       {"name": "my_add", "rva": 0x1000, "size": 32,
        "returnTypeId": 1, "argTypeIds": [1, 1],
        "signatureIndex": 0,            # индекс в type_contract["functions"]
        # параметры и локальные переменные на стеке: адрес = baseRegister + offset.
        # С указателем кадра — от RBP/EBP (у локальных offset < 0), иначе от RSP/ESP после пролога
        "locals": [{"name": "a1", "typeId": 2, "baseRegister": "RSP", "offset": 0}]},
     ],
     "globals": [
       {"name": "g_counter", "rva": 0x3000, "typeId": 2},   # typeId 0 — тип неизвестен
     ],
   }

3) diagnostics — список типов, которые не удалось выразить
   (они экспортированы как Primitive "NotTranslated", а не молча заменены):
   [{"where": "my_func: arg 0", "ida_type": "struct Foo", "reason": "unsupported type"}]

Непредставимый layout UDT, неизвестный размер полного UDT и неоднозначная ячейка
битового поля вызывают UnsupportedTypeError: частично описанный UDT не возвращается.
При DEGRADE_ON_UNSUPPORTED = True (по умолчанию) add_top() откатывает такой тип и помечает
его использование NotTranslated с записью в diagnostics, сбор не прерывается.
Новые виды требуют поддержки v2 в генераторе и его обёртке.

Запуск из IDA: File -> Script file... -> main.py — соберёт данные, положит их в
глобальную переменную RESULT и напечатает сводку.
Batch-режим с отладочным JSON:  idat64 -A -S"main.py C:\\out\\dump.json" target.i64
"""

import json

import ida_auto
import ida_bytes
import ida_frame
import ida_funcs
import ida_idaapi
import ida_idp
import ida_kernwin
import ida_nalt
import ida_name
import ida_pro
import ida_segment
import ida_typeinf
import ida_ua
import idautils
import idc

# --------------------------------------------------------------------------- #
# Настройки
# --------------------------------------------------------------------------- #

CONTRACT_VERSION = 2

# Использовать декомпилятор Hex-Rays: точнее прототипы и локальные переменные,
# но сильно медленнее на больших бинарях.
USE_HEXRAYS = True

# Добавлять в таблицу типов типы локальных переменных (Hex-Rays lvars / стековый фрейм).
COLLECT_LOCAL_VARS = True

# Добавлять в таблицу типов типы глобальных переменных (именованные данные с типом).
COLLECT_GLOBAL_VARS = True

# Безымянные _BYTE/_WORD/_DWORD/_QWORD/_OWORD -> беззнаковое целое того же размера.
# Если False — такие типы считаются неподдерживаемыми.
UNKNOWN_SIZED_AS_UNSIGNED = True

# True — неподдерживаемый тип вызывает исключение вместо пометки NotTranslated.
STRICT = False

# True — структуры, union и enum экспортируются как типы контракта v2.
# False — режим v1: любой такой тип помечается NotTranslated (запись в diagnostics), как было до v2.
# Нужен, пока TPI backend не умеет писать v2-типы: иначе generate() отказывает на любом бинарнике со структурами.
EXPORT_UDT = True

# True — если UDT или указатель не удалось выразить (указатель не той разрядности, неподдерживаемый layout,
# битовое поле без однозначной ячейки, член без перевода и т.п.), использование типа в сигнатуре, локальной
# переменной или глобале помечается NotTranslated с записью в diagnostics, а работа продолжается.
# False (и STRICT = True) — UnsupportedTypeError прерывает сбор целиком.
DEGRADE_ON_UNSUPPORTED = True

# Явная пометка неподдерживаемого типа (llvm::codeview::SimpleTypeKind::NotTranslated).
UNSUPPORTED_KIND = "NotTranslated"

MAX_TYPE_DEPTH = 64
MAX_TYPE_ID = 0xFFFFFFFF

# Модификаторы (битовая маска контракта)
Q_NONE = 0
Q_CONST = 1
Q_VOLATILE = 2
Q_UNALIGNED = 4
Q_RESTRICT = 8


class UnsupportedTypeError(Exception):
    pass


# --------------------------------------------------------------------------- #
# Примитивы IDA -> SimpleTypeKind
# --------------------------------------------------------------------------- #

# Типы, которые надёжнее опознать по имени typedef'а, чем по базовому типу.
_NAMED_KINDS = {
    "HRESULT": "HResult",
    "wchar_t": "WideCharacter",
    "WCHAR": "WideCharacter",
    "char8_t": "Character8",
    "char16_t": "Character16",
    "char32_t": "Character32",
}

_INT_KINDS = {
    # size: (signed, unsigned)
    1: ("SignedCharacter", "UnsignedCharacter"),
    2: ("Int16Short", "UInt16Short"),
    4: ("Int32", "UInt32"),
    8: ("Int64Quad", "UInt64Quad"),
    16: ("Int128Oct", "UInt128Oct"),
}

_BOOL_KINDS = {1: "Boolean8", 2: "Boolean16", 4: "Boolean32", 8: "Boolean64", 16: "Boolean128"}

_FLOAT_KINDS = {
    2: "Float16",
    4: "Float32",
    6: "Float48",
    8: "Float64",
    10: "Float80",
    12: "Float80",
    16: "Float128",
}


def _type_size(tif):
    size = tif.get_size()
    if size is None or size == ida_typeinf.BADSIZE:
        return None
    return int(size)


def _type_str(tif):
    try:
        return str(tif)
    except Exception:
        return "<?>"


def _int_kind(size, unsigned):
    pair = _INT_KINDS.get(size)
    if pair is None:
        return None, "integer of unsupported size %r" % (size,)
    return (pair[1] if unsigned else pair[0]), None


def _named_kind(tif):
    for getter in ("get_type_name", "get_final_type_name"):
        try:
            name = getattr(tif, getter)()
        except Exception:
            continue
        if name and name in _NAMED_KINDS:
            return _NAMED_KINDS[name]
    return None


def primitive_kind(tif):
    """Не-указательный, не-массивный тип -> (SimpleTypeKind, None) или (None, причина)."""
    named = _named_kind(tif)
    if named:
        return named, None

    size = _type_size(tif)

    if tif.is_enum() or tif.is_udt():
        return None, "aggregate requires a v2 record"
    if tif.is_func():
        return None, "function type (contract has no function-pointer kind)"

    real = tif.get_realtype()  # раскрывает typedef'ы
    bt = real & ida_typeinf.TYPE_BASE_MASK
    mt = real & ida_typeinf.TYPE_FLAGS_MASK

    if bt in (ida_typeinf.BT_VOID, ida_typeinf.BT_UNK):
        if bt == ida_typeinf.BT_VOID and mt == 0:
            return "Void", None
        # _BYTE / _WORD / _DWORD / _QWORD / _OWORD / _UNKNOWN
        if not size:
            return None, "unknown type of unknown size"
        if not UNKNOWN_SIZED_AS_UNSIGNED:
            return None, "untyped data of size %d" % size
        return _int_kind(size, True)

    if bt == ida_typeinf.BT_INT8:
        if mt == ida_typeinf.BTMT_USIGNED:
            return "UnsignedCharacter", None
        if mt == ida_typeinf.BTMT_SIGNED:
            return "SignedCharacter", None
        return "NarrowCharacter", None  # char / __int8

    if bt == ida_typeinf.BT_INT16 and mt == ida_typeinf.BTMT_CHAR:
        return "WideCharacter", None
    if bt == ida_typeinf.BT_INT32 and mt == ida_typeinf.BTMT_CHAR:
        return "Character32", None

    if bt in (
        ida_typeinf.BT_INT16,
        ida_typeinf.BT_INT32,
        ida_typeinf.BT_INT64,
        ida_typeinf.BT_INT128,
        ida_typeinf.BT_INT,
    ):
        return _int_kind(size, mt == ida_typeinf.BTMT_USIGNED)

    if bt == ida_typeinf.BT_BOOL:
        kind = _BOOL_KINDS.get(size or 1)
        return (kind, None) if kind else (None, "bool of size %r" % (size,))

    if bt == ida_typeinf.BT_FLOAT:
        kind = _FLOAT_KINDS.get(size)
        return (kind, None) if kind else (None, "float of size %r" % (size,))

    if bt == ida_typeinf.BT_BITFIELD:
        return None, "bitfield"

    return None, "unsupported IDA base type 0x%X" % real


# --------------------------------------------------------------------------- #
# Модификаторы и виды указателей
# --------------------------------------------------------------------------- #


def _qualifiers(tif):
    q = Q_NONE
    try:
        if tif.is_const():
            q |= Q_CONST
    except Exception:
        pass
    try:
        if tif.is_volatile():
            q |= Q_VOLATILE
    except Exception:
        pass
    return q


def _pointer_restrict(tif):
    """__restrict у самого указателя (атрибут TAPTR_RESTRICT)."""
    restrict = getattr(ida_typeinf, "TAPTR_RESTRICT", None)
    if restrict is None:
        return 0
    try:
        pi = ida_typeinf.ptr_type_data_t()
        if tif.get_ptr_details(pi) and (pi.taptr_bits & restrict) == restrict:
            return Q_RESTRICT
    except Exception:
        pass
    return 0


def _reference_kind(tif):
    """IDA хранит ссылки как BT_PTR; различаем их по декларации."""
    s = _type_str(tif).strip()
    for suffix in (" const", " volatile", "const", "volatile"):
        if s.endswith(suffix):
            s = s[: -len(suffix)].rstrip()
    if s.endswith("&&"):
        return "RValueReference"
    if s.endswith("&"):
        return "LValueReference"
    return None


# --------------------------------------------------------------------------- #
# Таблица типов
# --------------------------------------------------------------------------- #


class TypeTable(object):
    """Раздаёт общие ID с 1; UDT сопоставляет по исходной идентичности IDA."""

    def __init__(self, pointer_size=None):
        self.pointer_size = pointer_size
        self._ids = {}
        self.types = []
        self.diagnostics = []
        self._aggregates = {}
        self._building = set()
        self._names = {}

    def _intern(self, key, record):
        tid = self._ids.get(key)
        if tid is not None:
            return tid
        tid = len(self.types) + 1
        if tid > MAX_TYPE_ID:
            raise OverflowError("too many types: id exceeds %d" % MAX_TYPE_ID)
        rec = {"id": tid}
        rec.update(record)
        self._ids[key] = tid
        self.types.append(rec)
        return tid

    def primitive(self, base, qualifiers=Q_NONE):
        return self._intern(
            ("Primitive", base, qualifiers),
            {"kind": "Primitive", "base": base, "qualifiers": qualifiers},
        )

    def unsupported(self, tif, where, reason):
        ida_type = _type_str(tif) if tif is not None else "<none>"
        if STRICT:
            raise UnsupportedTypeError("%s: %s (%s)" % (where, ida_type, reason))
        self.diagnostics.append({"where": where, "ida_type": ida_type, "reason": reason})
        return self.primitive(UNSUPPORTED_KIND, Q_NONE)

    def _aggregate_key(self, tif, where):
        # Resolve typedef chains before using the library ordinal. Do not merge
        # unrelated UDTs just because equals_to() considers their layouts equal.
        ordinal = getattr(tif, "get_final_ordinal", lambda: 0)()
        til = getattr(tif, "get_til", lambda: None)()
        library = str(getattr(til, "this", til))
        if ordinal:
            return ("ordinal", library, int(ordinal))
        tid = getattr(tif, "get_tid", lambda: ida_idaapi.BADADDR)()
        if tid != ida_idaapi.BADADDR:
            return ("tid", int(tid))
        name = tif.get_final_type_name() or ""
        if name:
            return ("named", library, name)
        # An inline anonymous UDT belongs to its source occurrence. Its layout
        # is not an identity; independent identical inline UDTs stay separate.
        return ("inline", where)

    def aggregate(self, tif, where, depth):
        kind = "Enum" if tif.is_enum() else ("Union" if tif.is_union() else "Struct")
        key = self._aggregate_key(tif, where)
        name = tif.get_final_type_name() or ""
        if (getattr(tif, "is_anonymous_udt", lambda: False)()
                or getattr(tif, "is_anonymous_type_name", lambda: False)()):
            name = ""

        tid = self._aggregates.get(key)
        if tid is None and name:
            # IDA may expose the same named UDT through an ordinal in one
            # context and only its name or tid in another. Register each key
            # against one canonical record, including during recursive walks.
            tid = self._names.get(name)
            if tid is not None:
                rec = self.types[tid - 1]
                if rec["kind"] != kind:
                    raise ValueError("conflicting aggregate name %s: different kind" % name)
                # Different ordinals in the same type library (or different
                # local tids) positively identify different source types.
                for old_key, old_tid in self._aggregates.items():
                    if old_tid != tid:
                        continue
                    if (key[0] == old_key[0] == "ordinal" and key[1] == old_key[1]
                            and key[2] != old_key[2]):
                        raise ValueError("conflicting aggregate name %s: different ordinals" % name)
                    if key[0] == old_key[0] == "tid" and key[1] != old_key[1]:
                        raise ValueError("conflicting aggregate name %s: different tids" % name)
                self._aggregates[key] = tid

        if tid is not None:
            rec = self.types[tid - 1]
            if rec["kind"] != kind:
                raise ValueError("UDT identity changed kind at %s" % where)
            if tid not in self._building and not rec.get("incomplete"):
                size = _type_size(tif)
                if (kind != "Enum" and not getattr(tif, "is_forward_decl", lambda: False)()
                        and size is not None and size != rec.get("sizeBytes")):
                    raise ValueError("conflicting aggregate name %s: different size" % rec["name"])
            if tid in self._building or not rec.get("incomplete"):
                return tid
            if getattr(tif, "is_forward_decl", lambda: False)():
                return tid
        else:
            if depth >= MAX_TYPE_DEPTH:
                raise UnsupportedTypeError("%s: aggregate nesting limit" % where)
            tid = self._intern(("aggregate", key), {"kind": kind, "qualifiers": 0})
            name = name or "__anon_%d" % tid
            if name in self._names:
                raise ValueError("conflicting aggregate name %s" % name)
            self._names[name] = tid
            self._aggregates[key] = tid
            rec = self.types[tid - 1]
            rec["name"] = name
        self._building.add(tid)
        try:
            self._fill_aggregate(tif, rec, where, depth)
        finally:
            self._building.remove(tid)
        return tid

    def _fill_aggregate(self, tif, rec, where, depth):
        kind = rec["kind"]
        incomplete = getattr(tif, "is_forward_decl", lambda: False)()
        if kind == "Enum":
            details = ida_typeinf.enum_type_data_t()
            if not tif.get_enum_details(details) and not incomplete:
                raise UnsupportedTypeError("%s: cannot read enum details" % where)
            size = _type_size(tif)
            signed = tif.is_signed()
            base, reason = _int_kind(size, not signed)
            if base is None:
                raise UnsupportedTypeError("%s: %s" % (where, reason))
            rec["elementTypeId"] = self.primitive(base)
            values = []
            constants = (details[i] for i, _, _ in details.all_constants()) if hasattr(details, "all_constants") else iter(details)
            for member in constants:
                value = int(member.value)
                if signed and value >= 0:
                    bits = size * 8
                    mask = (1 << bits) - 1
                    if value <= mask:
                        if value & (1 << (bits - 1)):
                            value -= 1 << bits
                    elif (bits < 64 and value < (1 << 64)
                          and value >> bits == (1 << (64 - bits)) - 1
                          and value & (1 << (bits - 1))):
                        value -= 1 << 64
                    else:
                        raise UnsupportedTypeError("%s: enum value exceeds underlying type" % where)
                if not -(1 << 63) <= value < (1 << 63):
                    raise UnsupportedTypeError("%s: enum value exceeds int64" % where)
                values.append({"name": member.name, "value": value})
            rec.update(enumerators=[] if incomplete else values, incomplete=incomplete)
            return
        size = _type_size(tif)
        details = ida_typeinf.udt_type_data_t()
        complete = tif.get_udt_details(details)
        if size is None and not incomplete:
            raise UnsupportedTypeError("%s: complete UDT has unknown size" % where)
        rec.update(sizeBytes=0 if incomplete else size, members=[], incomplete=incomplete)
        if incomplete:
            return
        if not complete:
            raise UnsupportedTypeError("%s: cannot read UDT details" % where)
        bit_cell = None
        unnamed_count = 0
        for member_index, member in enumerate(details):
            if getattr(member, "is_gap", lambda: False)():
                continue
            offset = int(member.offset)
            # The current PDB contract cannot represent zero-sized arrays.
            # Keep the fixed layout of a structure with a flexible tail rather
            # than degrading the entire UDT (and every pointer to it).
            if (tif.is_struct() and member.type.is_array()
                    and int(member.type.get_array_nelems()) == 0
                    and offset == size * 8
                    and member_index == len(details) - 1):
                self.diagnostics.append({
                    "where": "%s: member %s" % (where, member.name),
                    "ida_type": _type_str(member.type),
                    "reason": "flexible array member omitted; fixed structure layout preserved",
                })
                continue
            if any(getattr(member, flag, lambda: False)() for flag in
                   ("is_baseclass", "is_virtbase", "is_method")):
                raise UnsupportedTypeError("%s: unsupported C++ member layout" % where)
            field = {"name": member.name, "offsetBytes": offset // 8}
            if member.type.is_bitfield():
                bi = ida_typeinf.bitfield_type_data_t()
                if not member.type.get_bitfield_details(bi):
                    raise UnsupportedTypeError("%s: cannot read bitfield" % where)
                if not bi.width:
                    bit_cell = None
                    continue
                base, reason = _int_kind(int(bi.nbytes), bi.is_unsigned)
                if base is None:
                    raise UnsupportedTypeError("%s: %s" % (where, reason))
                cell_size = int(bi.nbytes) * 8
                if (bit_cell is None or bit_cell[1] != cell_size
                        or offset < bit_cell[0]
                        or offset + int(bi.width) > bit_cell[0] + cell_size):
                    if offset % 8:
                        raise UnsupportedTypeError("%s: cannot determine bitfield storage cell" % where)
                    bit_cell = (offset, cell_size)
                field.update(typeId=self.primitive(base), bitSize=int(bi.width),
                             offsetBytes=bit_cell[0] // 8,
                             bitOffset=offset - bit_cell[0])
            else:
                bit_cell = None
                if offset % 8:
                    raise UnsupportedTypeError("%s: non-byte-aligned member" % where)
                field["typeId"] = self.add(member.type, "%s: member %s" % (where, member.name), depth + 1)
                member_rec = self.types[field["typeId"] - 1]
                if member_rec["kind"] == "Primitive" and member_rec.get("base") == UNSUPPORTED_KIND:
                    raise UnsupportedTypeError("%s: member %s has an untranslated type" % (where, member.name))
            if not member.name:
                # Синтетическое имя безымянного члена; формат не согласован в контракте (раздел 6), пока временный.
                field["name"] = "__unnamed%d" % unnamed_count
                unnamed_count += 1
            rec["members"].append(field)
        rec["members"].sort(key=lambda m: m["offsetBytes"])

    def add_top(self, tif, where):
        """add() для верхнего уровня: сигнатура, локальная переменная, глобал.

        При UnsupportedTypeError откатывает всё, что этот вызов успел добавить в таблицу
        (частично описанный UDT не остаётся), и возвращает NotTranslated с записью в diagnostics."""
        if STRICT or not DEGRADE_ON_UNSUPPORTED:
            return self.add(tif, where)
        n = len(self.types)
        try:
            return self.add(tif, where)
        except UnsupportedTypeError as exc:
            del self.types[n:]
            self._ids = {k: v for k, v in self._ids.items() if v <= n}
            self._aggregates = {k: v for k, v in self._aggregates.items() if v <= n}
            self._names = {k: v for k, v in self._names.items() if v <= n}
            self._building.clear()
            return self.unsupported(tif, where, str(exc))

    def add(self, tif, where, depth=0):
        """tinfo_t -> id типа в таблице."""
        if tif is None or tif.empty():
            return self.unsupported(tif, where, "no type information")
        if tif.is_udt() or tif.is_enum():
            if not EXPORT_UDT:
                return self.unsupported(tif, where, "UDT/enum export disabled (v1 mode)")
            q = _qualifiers(tif)
            canonical = ida_typeinf.tinfo_t(tif)
            canonical.clr_const_volatile()
            elem_id = self.aggregate(canonical, where, depth)
            if q:
                return self._intern(("Modified", elem_id, q),
                                    {"kind": "Modified", "elementTypeId": elem_id, "qualifiers": q})
            return elem_id
        if depth >= MAX_TYPE_DEPTH:
            return self.unsupported(tif, where, "nesting deeper than %d" % MAX_TYPE_DEPTH)

        if tif.is_ptr():
            size = _type_size(tif)
            if self.pointer_size is not None and size != self.pointer_size:
                raise UnsupportedTypeError("%s: pointer size does not match target" % where)
            elem_id = self.add(tif.get_pointed_object(), where, depth + 1)
            ref = _reference_kind(tif)
            if ref:
                return self._intern((ref, elem_id), {"kind": ref, "elementTypeId": elem_id})
            q = _qualifiers(tif) | _pointer_restrict(tif)
            return self._intern(
                ("Pointer", elem_id, q),
                {"kind": "Pointer", "elementTypeId": elem_id, "qualifiers": q},
            )

        if tif.is_array():
            count = int(tif.get_array_nelems())
            size = _type_size(tif)
            if count <= 0 or not size:
                return self.unsupported(tif, where, "array of unknown size")
            element = ida_typeinf.tinfo_t(tif.get_array_element())
            q = _qualifiers(tif)
            if q & Q_CONST:
                element.set_const()
            if q & Q_VOLATILE:
                element.set_volatile()
            elem_id = self.add(element, where, depth + 1)
            elem_rec = self.types[elem_id - 1]
            if elem_rec["kind"] == "Primitive" and elem_rec.get("base") == UNSUPPORTED_KIND:
                # элемент нулевого размера: массив из него недопустим по контракту
                return self.unsupported(tif, where, "array of untranslated element")
            return self._intern(
                ("Array", elem_id, count, size),
                {"kind": "Array", "elementTypeId": elem_id, "arrayCount": count, "sizeBytes": size},
            )

        base, reason = primitive_kind(tif)
        if base is None:
            return self.unsupported(tif, where, reason)
        return self.primitive(base, _qualifiers(tif))


# --------------------------------------------------------------------------- #
# Архитектура и соглашения о вызове
# --------------------------------------------------------------------------- #


def get_pointer_size():
    import ida_ida

    return 8 if ida_ida.inf_is_64bit() else 4

def _cc_map():
    names = {
        "CM_CC_CDECL": "NearC",
        "CM_CC_ELLIPSIS": "NearC",
        "CM_CC_VOIDARG": "NearC",
        "CM_CC_STDCALL": "NearStdCall",
        "CM_CC_PASCAL": "NearPascal",
        "CM_CC_FASTCALL": "NearFast",
        "CM_CC_THISCALL": "ThisCall",
        # LLVM 18.1.8 не содержит CodeView CallingConvention::Swift:
        # calling_convention() сообщит о неподдерживаемом соглашении.
    }
    result = {}
    for ida_name, cv_name in names.items():
        value = getattr(ida_typeinf, ida_name, None)
        if value is not None:
            result[value] = cv_name
    return result


_CC_MAP = _cc_map()


def _raw_cc(fi):
    for getter in ("get_cc",):
        try:
            return int(getattr(fi, getter)())
        except Exception:
            pass
    return int(fi.cc)


def calling_convention(fi, pointer_size):
    """func_type_data_t -> (имя llvm::codeview::CallingConvention, причина или None)."""
    try:
        cc = _raw_cc(fi) & ida_typeinf.CM_CC_MASK
    except Exception:
        if pointer_size == 8:
            return "NearC", "calling convention unavailable; assumed MSVC x64"
        return "NearC", "calling convention unavailable"
    swift = getattr(ida_typeinf, "CM_CC_SWIFT", None)
    if swift is not None and cc == swift:
        return "NearC", "Swift calling convention is unsupported by LLVM 18.1.8; substituted NearC"
    if pointer_size == 8:
        # Для MSVC x64 используем NearC; другие распознанные ABI нельзя подменять молча.
        if cc not in _CC_MAP:
            return "NearC", "unsupported IDA calling convention 0x%X; substituted NearC" % cc
        return "NearC", None
    name = _CC_MAP.get(cc)
    if name is None:
        return "NearC", "unsupported IDA calling convention 0x%X" % cc
    return name, None


def is_variadic(tif, fi):
    for obj in (fi, tif):
        try:
            return bool(obj.is_vararg_cc())
        except Exception:
            pass
    try:
        cc = _raw_cc(fi) & ida_typeinf.CM_CC_MASK
        return cc in (
            getattr(ida_typeinf, "CM_CC_ELLIPSIS", -1),
            getattr(ida_typeinf, "CM_CC_SPECIALE", -1),
        )
    except Exception:
        return False


# --------------------------------------------------------------------------- #
# Hex-Rays (опционально)
# --------------------------------------------------------------------------- #

_hexrays_ready = None

# Плагины декомпилятора IDA 9 (hexx64 покрывает и x86, и x64).
_HEXRAYS_PLUGINS = ("hexx64", "hexarm", "hexmips", "hexppc", "hexrv", "hexv850", "hexarc")


def _hexrays_available():
    global _hexrays_ready
    if _hexrays_ready is None:
        _hexrays_ready = False
        try:
            import ida_hexrays

            _hexrays_ready = bool(ida_hexrays.init_hexrays_plugin())
            if not _hexrays_ready:
                # idalib и часть batch-запусков не загружают декомпилятор сами
                import ida_loader

                for plugin in _HEXRAYS_PLUGINS:
                    if ida_loader.load_plugin(plugin) and ida_hexrays.init_hexrays_plugin():
                        _hexrays_ready = True
                        break
        except Exception:
            _hexrays_ready = False
        if not _hexrays_ready:
            # Без декомпилятора IDA для x64 знает только пустой прототип "__int64 __fastcall()",
            # поэтому у функций без явно заданного типа тип будет неизвестен.
            print(
                "[IDAparser] ВНИМАНИЕ: декомпилятор Hex-Rays недоступен, прототипы функций без явного "
                "типа будут неизвестны (в PDB такие функции пойдут без типа)"
            )
    return _hexrays_ready


def decompile(ea):
    if not (USE_HEXRAYS and _hexrays_available()):
        return None
    try:
        import ida_hexrays

        return ida_hexrays.decompile(ea)
    except Exception:
        return None


# --------------------------------------------------------------------------- #
# Прототипы функций
# --------------------------------------------------------------------------- #


def get_func_tinfo(ea, cfunc=None):
    tif = ida_typeinf.tinfo_t()

    # 1. Явно заданный тип (пользователь / FLIRT / PDB / TIL)
    if ida_nalt.get_tinfo(tif, ea) and tif.is_func():
        return tif

    # 2. Hex-Rays
    if cfunc is not None:
        tif = ida_typeinf.tinfo_t()
        try:
            if cfunc.get_func_type(tif) and tif.is_func():
                return tif
        except Exception:
            pass

    # 3. Эвристика IDA
    tif = ida_typeinf.tinfo_t()
    try:
        if ida_typeinf.guess_tinfo(tif, ea) == ida_typeinf.GUESS_FUNC_OK and tif.is_func():
            return tif
    except Exception:
        pass

    return None


def build_signature(table, name, ea, pointer_size, cfunc=None):
    """-> (dict сигнатуры по контракту, func_type_data_t или None, если прототипа нет).

    func_type_data_t нужен, чтобы найти параметры среди переменных на стеке (см. function_locals).
    """
    tif = get_func_tinfo(ea, cfunc)
    fi = ida_typeinf.func_type_data_t()

    if tif is None or not tif.get_func_details(fi):
        ret_id = table.unsupported(None, "%s: prototype" % name, "no function type information")
        return {
            "returnTypeId": ret_id,
            "argTypeIds": [],
            "callingConvention": "NearC",
            "variadic": False,
        }, None

    ret_id = table.add_top(fi.rettype, "%s: return" % name)
    arg_ids = [table.add_top(fi[i].type, "%s: arg %d" % (name, i)) for i in range(fi.size())]

    cc, cc_problem = calling_convention(fi, pointer_size)
    if cc_problem:
        table.diagnostics.append(
            {"where": "%s: calling convention" % name, "ida_type": _type_str(tif), "reason": cc_problem}
        )

    return {
        "returnTypeId": ret_id,
        "argTypeIds": arg_ids,
        "callingConvention": cc,
        "variadic": is_variadic(tif, fi),
    }, fi


# --------------------------------------------------------------------------- #
# Переменные функций: параметры и локальные на стеке
# --------------------------------------------------------------------------- #
#
# Генератор пишет переменную как "лежит по адресу RSP + offset" (S_REGREL32), где RSP взят
# после пролога функции. В IDA структура фрейма начинается как раз там: локальные переменные
# с 0, дальше сохранённые регистры, адрес возврата и аргументы на стеке. Поэтому offset —
# это смещение члена в структуре фрейма (минус начало области локальных, обычно 0).


# Служебные члены стекового фрейма: адрес возврата и сохранённые регистры.
# IDA 9 называет их "__return_address" / "__saved_registers", IDA 7-8 — " r" / " s".
_RETADDR_FRAME_NAMES = frozenset(("__return_address", " r"))
_SPECIAL_FRAME_NAMES = _RETADDR_FRAME_NAMES | frozenset(("__saved_registers", " s"))

# Сколько первых инструкций функции смотреть в поисках сохранения параметров на стек.
_MAX_PROLOGUE_INSNS = 32

# Разрядность ea_t/uval_t в этой IDA: 64 (ida64, IDA 9) или 32 (ida.exe IDA 7-8 для 32-битных файлов).
_EA_BITS = 64 if ida_idaapi.BADADDR == 0xFFFFFFFFFFFFFFFF else 32


def _signed(value):
    """ea_t/uval_t -> знаковое число. Смещения во фрейме бывают отрицательными, а IDA отдаёт
    их как беззнаковые: -8 приходит как 0xFFFFFFFFFFFFFFF8."""
    value = int(value)
    if value >= 1 << (_EA_BITS - 1):
        value -= 1 << _EA_BITS
    return value


def _flag(obj, name):
    """Значение bool-метода или свойства, если оно есть (API меняется между версиями)."""
    attr = getattr(obj, name, None)
    if attr is None:
        return False
    try:
        return bool(attr() if callable(attr) else attr)
    except Exception:
        return False


def _frame_offset(pfn, getter, fallback):
    func = getattr(ida_frame, getter, None)
    if func is not None:
        try:
            return int(func(pfn))
        except Exception:
            pass
    return int(fallback())


def _frame_lvars_offset(pfn):
    """Начало области локальных переменных в структуре фрейма (обычно 0)."""
    return _frame_offset(pfn, "frame_off_lvars", lambda: 0)


def _frame_args_offset(pfn):
    """Начало аргументов на стеке в структуре фрейма (сразу за адресом возврата)."""
    return _frame_offset(
        pfn, "frame_off_args", lambda: pfn.frsize + pfn.frregs + ida_frame.get_frame_retsize(pfn)
    )


def _frame_members_ida9(pfn):
    """IDA 9.x: фрейм — tinfo_t-структура. Смещения членов в ней в БИТАХ."""
    frame = ida_typeinf.tinfo_t()
    if not frame.get_func_frame(pfn):
        return None
    udt = ida_typeinf.udt_type_data_t()
    if not frame.get_udt_details(udt):
        return None
    result = {}
    for i in range(udt.size()):
        m = udt[i]
        if not m.name or m.name in _SPECIAL_FRAME_NAMES:
            continue
        if _flag(m, "is_retaddr") or _flag(m, "is_savregs"):
            continue
        tif = ida_typeinf.tinfo_t(m.type) if m.type is not None and not m.type.empty() else None
        result.setdefault(int(m.offset) // 8, (m.name, tif))
    return result


def _frame_members_ida8(pfn):
    """IDA 7.x/8.x: фрейм — struc_t из ida_struct, смещения в байтах."""
    import ida_struct

    frame = ida_frame.get_frame(pfn)
    if frame is None:
        return {}
    result = {}
    for i in range(frame.memqty):
        mptr = frame.get_member(i)
        name = ida_struct.get_member_name(mptr.id)
        if not name or name in _SPECIAL_FRAME_NAMES:
            continue
        tif = ida_typeinf.tinfo_t()
        result.setdefault(_signed(mptr.soff), (name, tif if ida_struct.get_member_tinfo(tif, mptr) else None))
    return result


def frame_members(pfn):
    """Члены стекового фрейма без адреса возврата и сохранённых регистров, вместе с аргументами
    на стеке -> {смещение в структуре фрейма (байты): (имя IDA, tinfo_t или None)}."""
    try:
        res = _frame_members_ida9(pfn)
        if res is not None:
            return res
    except Exception:
        pass
    try:
        return _frame_members_ida8(pfn)
    except Exception:
        return {}


def _hexrays_stack_vars(cfunc):
    """Переменные Hex-Rays, лежащие на стеке -> {смещение в структуре фрейма: (имя, tinfo_t)}.

    Регистровые переменные (в том числе параметры в ecx/edx) сюда не попадают: у них нет места
    на стеке, которое можно описать для отладчика.
    """
    result = {}
    if cfunc is None:
        return result
    try:
        mba = cfunc.mba
        for lv in cfunc.get_lvars():
            if lv.is_stk_var():
                off = _signed(mba.stkoff_vd2ida(lv.get_stkoff()))
                result.setdefault(off, (lv.name, ida_typeinf.tinfo_t(lv.type())))
    except Exception:
        pass
    return result


def _spilled_register_args(pfn, fi):
    """Регистровые параметры, которые функция в начале кладёт на стек (`mov [rsp+X], ecx`)
    -> {смещение в структуре фрейма: номер параметра}.

    Так делают сборки без оптимизации: значение параметра потом живёт именно в этой ячейке.
    Hex-Rays такие ячейки сливает с регистром и как переменные не показывает, поэтому ищем их
    по инструкциям: от начала функции до первого перехода или вызова, пока регистр не перезаписан.
    """
    by_reg = {}
    for i in range(fi.size()):
        loc = fi[i].argloc
        if loc.is_reg1():
            by_reg.setdefault(loc.reg1(), i)
    if not by_reg:
        return {}

    changes = (ida_idp.CF_CHG1, ida_idp.CF_CHG2, ida_idp.CF_CHG3, ida_idp.CF_CHG4)
    result = {}
    written = set()
    ea = pfn.start_ea
    for _ in range(_MAX_PROLOGUE_INSNS):
        if ea >= pfn.end_ea:
            break
        insn = ida_ua.insn_t()
        if ida_ua.decode_insn(insn, ea) <= 0:
            break
        src = insn.ops[1]
        if (
            ida_ua.print_insn_mnem(ea).startswith("mov")
            and src.type == ida_ua.o_reg
            and src.reg in by_reg
            and src.reg not in written
        ):
            off = ida_frame.calc_stkvar_struc_offset(pfn, insn, 0)
            if off != ida_idaapi.BADADDR:
                result.setdefault(_signed(off), by_reg[src.reg])
        feature = insn.get_canon_feature()
        if feature & ida_idp.CF_STOP or list(idautils.CodeRefsFrom(ea, False)):
            break  # ret, переход или вызов: пролог кончился
        for n, change in enumerate(changes):
            op = insn.ops[n]
            if feature & change and op.type == ida_ua.o_reg:
                written.add(op.reg)
        ea += insn.size
    return result


def _variable_base(pfn, pointer_size):
    """-> (регистр, функция "смещение в структуре фрейма -> смещение от этого регистра").

    У функции с указателем кадра (push rbp / mov rbp, rsp или lea rbp, [rsp+N]) считаем от RBP (EBP):
    он не меняется по ходу функции, даже когда меняется RSP (alloca, push аргументов перед вызовом
    в x86). Локальные переменные лежат ниже указателя кадра, их смещения отрицательные.
    Без указателя кадра считаем от RSP (ESP) после пролога: с него начинается структура фрейма IDA.
    """
    if pfn.flags & ida_funcs.FUNC_FRAME:
        register = "RBP" if pointer_size == 8 else "EBP"
        to_fp = getattr(ida_frame, "soff_to_fpoff", None)
        mask = (1 << _EA_BITS) - 1

        def from_frame_pointer(soff):
            if to_fp is not None:
                return _signed(to_fp(pfn, soff & mask))
            # frame.hpp: fp-смещение = смещение в структуре - frsize + fpd
            return soff - int(pfn.frsize) + _signed(pfn.fpd)

        return register, from_frame_pointer

    register = "RSP" if pointer_size == 8 else "ESP"
    base = _frame_lvars_offset(pfn)
    return register, lambda soff: soff - base


def function_locals(table, name, pfn, signature, fi, cfunc, pointer_size):
    """Параметры и локальные переменные функции на стеке -> [{name, typeId, baseRegister, offset}].

    Источники (по убыванию приоритета для одного смещения):
      1. параметр из прототипа: сохранённый в прологе регистр или параметр на стеке;
      2. переменная Hex-Rays (имя и тип точнее, чем у IDA);
      3. член стекового фрейма IDA (var_8, arg_0) с его типом (_DWORD и т.п.).
    Регистр и знак смещения см. в _variable_base: от RBP/EBP у функций с указателем кадра
    (смещения локальных отрицательные), иначе от RSP/ESP после пролога. Без указателя кадра в x86
    ESP может сдвигаться внутри функции (push перед вызовами), тогда отладчик покажет неверные значения.

    Порядок важен: сначала параметры в порядке аргументов, потом остальные переменные по смещению.
    У S_REGREL32 нет признака "параметр", и отладчик считает параметрами первые N переменных
    (N — число аргументов в типе функции).
    """
    register, to_offset = _variable_base(pfn, pointer_size)
    members = frame_members(pfn)
    hexrays = _hexrays_stack_vars(cfunc)

    params = {}  # номер параметра -> смещение в структуре фрейма
    if fi is not None:
        for off, i in sorted(_spilled_register_args(pfn, fi).items()):
            params.setdefault(i, off)
        args_area = _frame_args_offset(pfn)
        for i in range(fi.size()):
            loc = fi[i].argloc
            if loc.is_stkoff():
                params.setdefault(i, args_area + int(loc.stkoff()))

    def record(var_name, type_id, off):
        return {"name": var_name, "typeId": type_id, "baseRegister": register, "offset": to_offset(off)}

    result = []
    for i in sorted(params):
        result.append(record(fi[i].name or "a%d" % (i + 1), signature["argTypeIds"][i], params[i]))

    param_offsets = set(params.values())
    for off in sorted((set(members) | set(hexrays)) - param_offsets):
        hx_name, hx_tif = hexrays.get(off, (None, None))
        ida_name_, ida_tif = members.get(off, (None, None))
        var_name = hx_name or ida_name_ or "var_%X" % off
        type_id = table.add_top(hx_tif if hx_tif is not None else ida_tif, "%s: local %s" % (name, var_name))
        result.append(record(var_name, type_id, off))
    return result


# --------------------------------------------------------------------------- #
# Глобальные переменные
# --------------------------------------------------------------------------- #

# Сегменты с данными, где могут лежать глобальные переменные.
_DATA_SEGMENT_TYPES = frozenset(
    (ida_segment.SEG_NORM, ida_segment.SEG_DATA, ida_segment.SEG_BSS, ida_segment.SEG_COMM)
)
# Служебные таблицы PE: исключения, релокации, ресурсы.
_SKIP_SEGMENTS = frozenset((".pdata", ".reloc", ".rsrc"))


def is_extern(ea):
    """Фейковый сегмент extern, который IDA создаёт для импортов: в образе его нет."""
    seg = ida_segment.getseg(ea)
    return seg is not None and seg.type == ida_segment.SEG_XTRN


def _sized_array(tif, item_size):
    """char[] (без длины) -> char[N] по реальному размеру элемента данных в IDB."""
    elem = tif.get_array_element()
    elem_size = _type_size(elem)
    if not elem_size or item_size <= 0 or item_size % elem_size:
        return None
    sized = ida_typeinf.tinfo_t()
    if sized.create_array(elem, item_size // elem_size):
        return sized
    return None


def _referenced_from_code(ea):
    return any(ida_bytes.is_code(ida_bytes.get_flags(x.frm)) for x in idautils.XrefsTo(ea))


def _data_tinfo(ea):
    """Тип элемента данных: заданный явно, иначе догадка IDA по самим данным (dword -> int)."""
    tif = ida_typeinf.tinfo_t()
    if ida_nalt.get_tinfo(tif, ea):
        return tif
    tif = ida_typeinf.tinfo_t()
    try:
        if ida_typeinf.guess_tinfo(tif, ea) != ida_typeinf.GUESS_FUNC_FAILED and not tif.empty():
            return tif
    except Exception:
        pass
    return None


def global_vars():
    """Глобальные переменные -> [(имя, адрес, tinfo_t или None)].

    Берём элементы данных с именем в сегментах данных:
      - с настоящим именем (задано пользователем, из FLIRT, экспорта и т.п.);
      - с автоименем вида dword_140003000, если на них ссылается код.
    Пропускаем строковые литералы (aSecret) без пользовательского имени и служебные таблицы PE.
    Части массива, на которые код не ссылается, IDA не именует: такой массив придёт одним
    элементом (тем, к которому обращается код), пока его не разметить в IDA.
    """
    result = []
    for seg_ea in idautils.Segments():
        seg = ida_segment.getseg(seg_ea)
        if seg is None or seg.type not in _DATA_SEGMENT_TYPES:
            continue
        if ida_segment.get_segm_name(seg) in _SKIP_SEGMENTS:
            continue
        for ea in idautils.Heads(seg.start_ea, seg.end_ea):
            flags = ida_bytes.get_flags(ea)
            if not ida_bytes.is_data(flags):
                continue
            name = ida_name.get_name(ea)
            if not name:
                continue
            if ida_bytes.is_strlit(flags) and not ida_bytes.has_user_name(flags):
                continue
            if not (ida_bytes.has_name(flags) or _referenced_from_code(ea)):
                continue
            tif = _data_tinfo(ea)
            if tif is not None and tif.is_func():
                continue
            if tif is not None and tif.is_array() and tif.get_array_nelems() <= 0:
                tif = _sized_array(tif, int(ida_bytes.get_item_size(ea))) or tif
            result.append((name, int(ea), tif))
    return result


# --------------------------------------------------------------------------- #
# Сбор
# --------------------------------------------------------------------------- #


def _signature_key(sig):
    return (
        sig["returnTypeId"],
        tuple(sig["argTypeIds"]),
        sig["callingConvention"],
        sig["variadic"],
    )


def collect():
    """-> (type_contract, functions_export, diagnostics) — только Python-объекты."""
    pointer_size = get_pointer_size()
    image_base = int(ida_nalt.get_imagebase())

    table = TypeTable(pointer_size)
    signatures = []
    signature_index = {}
    functions = []

    for ea in idautils.Functions():
        pfn = ida_funcs.get_func(ea)
        if pfn is None or is_extern(pfn.start_ea):
            continue  # импорты из extern — не код образа; их .plt-заглушки остаются

        start = int(pfn.start_ea)
        name = ida_funcs.get_func_name(start)
        cfunc = decompile(start)

        sig, fi = build_signature(table, name, start, pointer_size, cfunc)
        key = _signature_key(sig)
        idx = signature_index.get(key)
        if idx is None:
            idx = len(signatures)
            signature_index[key] = idx
            signatures.append(sig)

        locals_ = []
        if COLLECT_LOCAL_VARS:
            locals_ = function_locals(table, name, pfn, sig, fi, cfunc, pointer_size)

        functions.append(
            {
                "name": name,
                "rva": start - image_base,
                "size": int(pfn.end_ea - pfn.start_ea),
                "returnTypeId": sig["returnTypeId"],
                "argTypeIds": list(sig["argTypeIds"]),
                "signatureIndex": idx,
                "locals": locals_,
            }
        )

    globals_ = []
    if COLLECT_GLOBAL_VARS:
        for var_name, ea, tif in global_vars():
            rva = ea - image_base
            if not 0 <= rva <= 0xFFFFFFFF:
                # IDA добавляет свои сегменты вне образа (у драйверов, например, KUSER_SHARED_DATA
                # по 0xFFFFF78000000000): в PDB такую переменную не описать, пишем в diagnostics
                table.diagnostics.append(
                    {"where": "global %s" % var_name, "ida_type": "",
                     "reason": "address 0x%X is outside the image" % ea}
                )
                continue
            globals_.append({"name": var_name, "rva": rva, "typeId": table.add_top(tif, "global %s" % var_name)})

    type_contract = {
        "version": CONTRACT_VERSION,
        "pointerSize": pointer_size,
        "types": table.types,
        "functions": signatures,
    }
    functions_export = {
        "image_base": image_base,
        "functions": functions,
        "globals": globals_,
    }
    validate(type_contract, functions_export)
    return type_contract, functions_export, table.diagnostics


# --------------------------------------------------------------------------- #
# Проверка правил контракта
# --------------------------------------------------------------------------- #


def validate(contract, functions_export=None):
    """Проверяет типы v2, размещение полей, циклы и ссылки переменных на типы;
    бросает ValueError при нарушении."""
    def check_strings(value):
        if isinstance(value, str):
            if "\0" in value:
                raise ValueError("embedded NUL in exported string")
            value.encode("utf-8")
        elif isinstance(value, dict):
            for item in value.values():
                check_strings(item)
        elif isinstance(value, (list, tuple)):
            for item in value:
                check_strings(item)

    check_strings(contract)
    check_strings(functions_export)
    if contract["pointerSize"] not in (4, 8):
        raise ValueError("pointerSize must be 4 or 8, got %r" % contract["pointerSize"])

    by_id = {}
    for t in contract["types"]:
        tid = t["id"]
        if type(tid) is not int or not (0 < tid <= MAX_TYPE_ID):
            raise ValueError("bad type id %r" % tid)
        if tid in by_id:
            raise ValueError("duplicate type id %d" % tid)
        by_id[tid] = t

    integers = {base: size for size, pair in _INT_KINDS.items() for base in pair}
    integers.update(NarrowCharacter=1, WideCharacter=2, Character8=1, Character16=2, Character32=4)
    primitives = dict(integers)
    primitives.update({base: size for size, base in _BOOL_KINDS.items()})
    primitives.update({base: size for size, base in _FLOAT_KINDS.items()})
    primitives["Float80"] = 10
    primitives.update(Void=0, HResult=4, NotTranslated=0)
    integers.update(SByte=1, Byte=1, Int16=2, UInt16=2, Int32Long=4,
                    UInt32Long=4, Int64=8, UInt64=8)
    primitives.update(integers)

    def text(value, label, required=False):
        if not isinstance(value, str) or "\0" in value or (required and not value):
            raise ValueError("invalid %s" % label)
        value.encode("utf-8")

    def uint(value, bits, label):
        if type(value) is not int or not 0 <= value < (1 << bits):
            raise ValueError("invalid %s" % label)

    names, unique_names = set(), set()
    udts = ("Struct", "Union", "Enum")
    indirect = ("Pointer", "LValueReference", "RValueReference")
    for t in by_id.values():
        kind = t["kind"]
        if kind not in ("Primitive", "Array", "Modified") + udts + indirect:
            raise ValueError("unknown type kind %s" % kind)
        uint(t["id"], 32, "type id")
        q = t.get("qualifiers", 0)
        uint(q, 16, "qualifiers")
        if q & ~15 or (q & Q_RESTRICT and kind != "Pointer"):
            raise ValueError("invalid qualifiers")
        if kind in udts + ("Array", "LValueReference", "RValueReference") and q:
            raise ValueError("qualifiers must be on the canonical target or Modified")
        if kind == "Modified" and not q:
            raise ValueError("Modified requires qualifiers")
        uint(t.get("sizeBytes", 0), 64, "sizeBytes")
        if kind not in ("Struct", "Union", "Array") and t.get("sizeBytes", 0):
            raise ValueError("sizeBytes not allowed for %s" % kind)
        if kind != "Primitive" and t.get("base", ""):
            raise ValueError("base only allowed for Primitive")
        if kind not in udts:
            if (t.get("name") or t.get("uniqueName") or t.get("incomplete", False)
                    or t.get("members") or t.get("enumerators")):
                raise ValueError("UDT fields not allowed for %s" % kind)
        else:
            name = t.get("name", "")
            text(name, "UDT name", True)
            if name in names:
                raise ValueError("duplicate aggregate name %r" % name)
            names.add(name)
            unique = t.get("uniqueName", "")
            text(unique, "uniqueName")
            if unique:
                if unique in unique_names:
                    raise ValueError("duplicate uniqueName")
                unique_names.add(unique)
            if type(t.get("incomplete", False)) is not bool:
                raise ValueError("incomplete must be bool")
            if len(t.get("members", [])) > 65535 or len(t.get("enumerators", [])) > 65535:
                raise ValueError("UDT member count exceeds 65535")
            if ((kind == "Enum" and t.get("members"))
                    or (kind != "Enum" and t.get("enumerators"))):
                raise ValueError("wrong UDT member list")
            if t.get("incomplete") and (t.get("members") or t.get("enumerators") or t.get("sizeBytes", 0)):
                raise ValueError("invalid incomplete UDT")
        refs = [m.get("typeId", 0) for m in t.get("members", [])]
        if kind in indirect + ("Array", "Enum", "Modified"):
            refs.append(t.get("elementTypeId", 0))
        elif t.get("elementTypeId", 0):
            raise ValueError("unexpected elementTypeId")
        for ref in refs:
            uint(ref, 32, "referenced id")
            if ref == 0 or ref not in by_id:
                raise ValueError("type %d references a missing type" % t["id"])
        if kind == "Modified" and by_id[t["elementTypeId"]]["kind"] not in udts:
            raise ValueError("Modified must refer to a canonical UDT")
        if kind == "Enum":
            base = by_id[t["elementTypeId"]]
            if base["kind"] != "Primitive" or base.get("base") not in integers:
                raise ValueError("enum underlying type must be an integer Primitive")
            bits = integers[base["base"]] * 8
            unsigned = base["base"].startswith("U") or base["base"] in ("Byte", "Character8", "Character16", "Character32", "WideCharacter")
            lo, hi = (0, (1 << bits) - 1) if unsigned else (-(1 << (bits - 1)), (1 << (bits - 1)) - 1)
            for e in t.get("enumerators", []):
                text(e.get("name", ""), "enumerator name", True)
                value = e.get("value", 0)
                if type(value) is not int or not max(lo, -(1 << 63)) <= value <= min(hi, (1 << 63) - 1):
                    raise ValueError("enum value exceeds underlying type or int64")

    sizes, active = {}, set()

    def require_value(tid):
        size = size_of(tid)
        if size is None:
            raise ValueError("incomplete type %d used by value" % tid)
        return size

    def size_of(tid):
        if tid in sizes:
            return sizes[tid]
        if tid in active:
            raise ValueError("type %d has a by-value cycle" % tid)
        active.add(tid)
        t = by_id[tid]
        kind = t["kind"]
        if kind == "Modified":
            size = size_of(t["elementTypeId"])
        elif t.get("incomplete"):
            size = None
        elif kind == "Primitive":
            size = primitives.get(t["base"])
            if size is None:
                raise ValueError("unknown primitive %s" % t["base"])
        elif kind in ("Pointer", "LValueReference", "RValueReference"):
            size = contract["pointerSize"]
        elif kind == "Enum":
            base = by_id[t["elementTypeId"]]
            if base["kind"] != "Primitive" or base.get("base") not in integers:
                raise ValueError("enum underlying type must be an integer Primitive")
            if t.get("sizeBytes", 0):
                raise ValueError("enum must not specify sizeBytes")
            if any(not -(1 << 63) <= e["value"] < (1 << 63) for e in t.get("enumerators", [])):
                raise ValueError("enum value exceeds int64")
            size = require_value(base["id"])
        elif kind == "Array":
            elem = require_value(t["elementTypeId"])
            size = t["sizeBytes"]
            element = by_id[t["elementTypeId"]]
            if (element["kind"] in ("LValueReference", "RValueReference")
                    or elem <= 0 or size <= 0 or size % elem
                    or "arrayCount" in t and (type(t["arrayCount"]) is not int
                        or t["arrayCount"] <= 0 or size != elem * t["arrayCount"])):
                raise ValueError("invalid array element or size")
        else:
            size = t.get("sizeBytes", 0)
            if size <= 0:
                raise ValueError("complete aggregate must have a positive size")
            occupied, previous = [], -1
            for m in t.get("members", []):
                offset, width, bit = m.get("offsetBytes", 0), m.get("bitSize", 0), m.get("bitOffset", 0)
                text(m.get("name", ""), "member name", True)
                uint(offset, 64, "member offset")
                uint(width, 8, "bitSize")
                uint(bit, 8, "bitOffset")
                member_size = require_value(m["typeId"])
                if member_size == 0:
                    raise ValueError("member has void or unknown size")
                if offset < previous or offset < 0 or offset + member_size > size:
                    raise ValueError("invalid member offset or size in type %d" % tid)
                previous = offset
                if kind == "Union" and offset != 0:
                    raise ValueError("union member offset must be zero")
                if width:
                    base = by_id[m["typeId"]]
                    if (base["kind"] != "Primitive" or base.get("base") not in integers
                            or not 0 < width <= 255 or not 0 <= bit <= 255
                            or bit + width > member_size * 8):
                        raise ValueError("invalid bitfield")
                elif bit:
                    raise ValueError("bitOffset without bitSize")
                start = offset * 8 + (bit if width else 0)
                end = start + (width or member_size * 8)
                if kind != "Union":
                    cell_start, cell_end = offset * 8, (offset + member_size) * 8
                    occupied.append((start, end, cell_start, cell_end, width))
            # Check actual bit ranges, then distinct storage cells. Sorting keeps
            # validation practical for the permitted 65535-member field lists.
            last_end = -1
            for start, end, _, _, _ in sorted(occupied):
                if start < last_end:
                    raise ValueError("overlapping members in type %d" % tid)
                last_end = end
            cells = sorted(set((lo, hi) for _, _, lo, hi, _ in occupied))
            last_end = -1
            for lo, hi in cells:
                if lo < last_end:
                    raise ValueError("overlapping storage cells in type %d" % tid)
                last_end = hi
        active.remove(tid)
        sizes[tid] = size
        return size

    for tid in by_id:
        size_of(tid)

    for i, f in enumerate(contract["functions"]):
        for tid in [f["returnTypeId"]] + list(f["argTypeIds"]):
            uint(tid, 32, "signature typeId")
            if tid not in by_id:
                raise ValueError("signature %d references missing type id %d" % (i, tid))
            require_value(tid)

    if functions_export is None:
        return
    variables = [v for fn in functions_export["functions"] for v in fn.get("locals", [])]
    variables.extend(functions_export.get("globals", []))
    for var in variables:
        uint(var["typeId"], 32, "variable typeId")
        if var["typeId"] in by_id:
            require_value(var["typeId"])
    for fn in functions_export["functions"]:
        for tid in ([fn["returnTypeId"]] if "returnTypeId" in fn else []) + list(fn.get("argTypeIds", [])):
            uint(tid, 32, "function typeId")
            if tid not in by_id:
                raise ValueError("function references missing type id %d" % tid)
            require_value(tid)
    # typeId 0 у переменной значит "тип неизвестен", остальные обязаны быть в таблице
    for fn in functions_export["functions"]:
        for var in fn.get("locals", []):
            if var["typeId"] != 0 and var["typeId"] not in by_id:
                raise ValueError("%s: local %s references missing type id %d" % (fn["name"], var["name"], var["typeId"]))
    for var in functions_export.get("globals", []):
        if var["typeId"] != 0 and var["typeId"] not in by_id:
            raise ValueError("global %s references missing type id %d" % (var["name"], var["typeId"]))


# --------------------------------------------------------------------------- #
# Запуск как скрипт
# --------------------------------------------------------------------------- #

RESULT = None  # (type_contract, functions_export, diagnostics) после запуска


def main():
    global RESULT
    batch = bool(ida_kernwin.cvar.batch)
    ida_auto.auto_wait()  # дождаться окончания автоанализа

    RESULT = collect()
    type_contract, functions_export, diagnostics = RESULT

    print(
        "[IDAparser] functions: %d, locals: %d, globals: %d, types: %d, signatures: %d, unsupported: %d"
        % (
            len(functions_export["functions"]),
            sum(len(fn["locals"]) for fn in functions_export["functions"]),
            len(functions_export["globals"]),
            len(type_contract["types"]),
            len(type_contract["functions"]),
            len(diagnostics),
        )
    )

    # Отладочный дамп: путь передаётся аргументом скрипта
    if len(idc.ARGV) > 1 and idc.ARGV[1]:
        with open(idc.ARGV[1], "w", encoding="utf-8") as f:
            json.dump(
                {
                    "type_contract": type_contract,
                    "functions_export": functions_export,
                    "diagnostics": diagnostics,
                },
                f,
                indent=2,
                ensure_ascii=False,
            )
        print("[IDAparser] debug dump -> %s" % idc.ARGV[1])
    

    if batch:
        ida_pro.qexit(0)


if __name__ == "__main__":
    main()
