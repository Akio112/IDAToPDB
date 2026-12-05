// Проверка типов из Input по контракту v2 (структуры, union, enum, Modified).
// Файл не зависит от LLVM, поэтому проверки можно собрать и прогнать отдельно от остального генератора.
#pragma once

#include <string>

#include "pdb_generator.hpp"

namespace pdbgen {

// Проверяет input.types, а также то, как типы используются в сигнатурах и переменных.
// На первом нарушении контракта бросает std::runtime_error с понятным текстом.
void checkTypes(const Input& input);

// true для kind, которые появились в v2: "Struct", "Union", "Enum", "Modified".
bool isV2Kind(const std::string& kind);

}  // namespace pdbgen
