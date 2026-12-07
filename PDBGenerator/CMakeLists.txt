cmake_minimum_required(VERSION 3.20)
project(make_pdb LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# Поиск пакета LLVM (путь передается снаружи через -DLLVM_DIR)
find_package(LLVM REQUIRED CONFIG)
message(STATUS "Найден LLVM ${LLVM_PACKAGE_VERSION} в ${LLVM_DIR}")

# Убираем зависимость от diaguids.lib для корректной сборки на Windows
if(TARGET LLVMDebugInfoPDB)
  get_target_property(_pdb_libs LLVMDebugInfoPDB INTERFACE_LINK_LIBRARIES)
  if(_pdb_libs)
    list(FILTER _pdb_libs EXCLUDE REGEX "diaguids")
    set_target_properties(LLVMDebugInfoPDB PROPERTIES INTERFACE_LINK_LIBRARIES "${_pdb_libs}")
  endif()
endif()

llvm_map_components_to_libnames(LLVM_LIBS DebugInfoPDB DebugInfoMSF DebugInfoCodeView Object BinaryFormat Support)

# Библиотека генератора. Её же подключает обёртка pybind11 (Амр): публичный заголовок include/pdb_generator.hpp.
add_library(pdbgen STATIC
    src/pdb_generator.cpp
    src/dbi_stream.cpp
    src/info_stream.cpp
    src/tpi_stream.cpp
    src/pe_image.cpp
    src/type_check.cpp
)
target_include_directories(pdbgen PUBLIC include)
target_include_directories(pdbgen SYSTEM PRIVATE ${LLVM_INCLUDE_DIRS})
target_compile_definitions(pdbgen PRIVATE ${LLVM_DEFINITIONS})
target_link_libraries(pdbgen PUBLIC ${LLVM_LIBS})

# Тестовый запуск: заполняет данные demo.exe и вызывает pdbgen::generate.
add_executable(make_pdb src/main.cpp)
target_link_libraries(make_pdb PRIVATE pdbgen)

# Тестовый запуск на типах контракта v2 (struct, union, enum, const struct): данные demo_structs.exe.
add_executable(make_structs_pdb tests/make_structs_pdb.cpp)
target_link_libraries(make_structs_pdb PRIVATE pdbgen)

# Модуль для Python (обёртка Амра src/python_bindings.cpp). Собирается, только если найден pybind11:
#   cmake -S . -B build -DPython_EXECUTABLE=<python.exe, которым пользуется IDA>
#                       -Dpybind11_DIR=<вывод "python -m pybind11 --cmakedir">
# Модуль подходит только к той версии Python, с которой собран (например, 3.12).
find_package(Python COMPONENTS Interpreter Development.Module QUIET)
find_package(pybind11 CONFIG QUIET)
if(pybind11_FOUND)
  pybind11_add_module(pdbgen_py src/python_bindings.cpp)
  target_link_libraries(pdbgen_py PRIVATE pdbgen)
  message(STATUS "pybind11 ${pybind11_VERSION}: собираю модуль pdbgen_py")
else()
  message(STATUS "pybind11 не найден: модуль pdbgen_py не собирается")
endif()
