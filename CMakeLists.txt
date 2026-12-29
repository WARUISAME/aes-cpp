# CMakeのバージョンを設定
cmake_minimum_required(VERSION 3.20)
project(aes-cpp LANGUAGES CXX)

if(WIN32 AND CMAKE_CXX_COMPILER_ID STREQUAL "MSVC" AND CMAKE_GENERATOR MATCHES "^Ninja")
    # A localized cl.exe and CMake's compiler probe can disagree about
    # the encoding of the /showIncludes prefix.
    set(_include_probe_dir "${CMAKE_CURRENT_BINARY_DIR}/CMakeFiles/aes-cpp-show-includes")
    file(MAKE_DIRECTORY "${_include_probe_dir}")
    file(WRITE "${_include_probe_dir}/aes_cpp_include_probe.h" "")
    file(WRITE "${_include_probe_dir}/probe.cpp" "#include \"aes_cpp_include_probe.h\"\n")
    execute_process(COMMAND "${CMAKE_CXX_COMPILER}" /nologo /showIncludes /EP
                            "${_include_probe_dir}/probe.cpp"
                    RESULT_VARIABLE _include_probe_result
                    OUTPUT_VARIABLE _include_probe_output
                    ERROR_VARIABLE _include_probe_output
                    ENCODING ANSI)
    if(_include_probe_result STREQUAL "0")
        string(REPLACE "\\" "/" _include_probe_output "${_include_probe_output}")
        string(REGEX MATCH "(^|\n)([^\r\n]*[ \t])([A-Za-z]:/|//)[^\r\n]*/aes_cpp_include_probe\\.h([\r\n]|$)"
               _include_probe_match "${_include_probe_output}")
        if(_include_probe_match)
            set(CMAKE_CL_SHOWINCLUDES_PREFIX "${CMAKE_MATCH_2}")
        endif()
    endif()
endif()

include(CTest)
find_package(Threads REQUIRED)
option(AES_CPP_ENABLE_BULK_THREADS "Use a helper thread for large records" ON)

# ライブラリのソースファイル
set(AES_SOURCES
    src/AES.cpp
    src/GFPoly.cpp
    src/Sbox.cpp
)

# 静的ライブラリとしてAES_Libraryを定義
add_library(aes-cpp STATIC ${AES_SOURCES})
target_link_libraries(aes-cpp PUBLIC Threads::Threads)
if(NOT AES_CPP_ENABLE_BULK_THREADS)
    target_compile_definitions(aes-cpp PRIVATE AES_CPP_SINGLE_THREADED)
endif()
if(WIN32)
    target_link_libraries(aes-cpp PUBLIC bcrypt)
endif()

if(CMAKE_SIZEOF_VOID_P EQUAL 8 AND CMAKE_SYSTEM_PROCESSOR MATCHES "^(AMD64|amd64|x86_64)$"
   AND (WIN32 OR CMAKE_SYSTEM_NAME STREQUAL "Linux"))
    include(CheckLanguage)
    check_language(ASM_NASM)
    if(CMAKE_ASM_NASM_COMPILER)
        enable_language(ASM_NASM)
        target_sources(aes-cpp PRIVATE src/AesCbc256.asm src/AesGcmX64.asm)
        target_compile_definitions(aes-cpp PRIVATE AES_CPP_NASM_X64)
    endif()
endif()

# インクルードディレクトリを追加
target_include_directories(aes-cpp PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/include/AES
)

# コンパイルオプション
if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(aes-cpp PRIVATE
        "$<$<COMPILE_LANGUAGE:CXX>:-Wno-ignored-attributes;-maes;-mssse3;-mpclmul>")
elseif(MSVC)
    #target_compile_options(aes-cpp PRIVATE /arch:AES)
endif()

target_compile_definitions(aes-cpp PRIVATE
    $<$<CONFIG:Debug>:_DEBUG>
)

# make example でサンプルをビルドできるカスタムターゲット
add_executable(example_target EXCLUDE_FROM_ALL examples/Main.cpp)
target_link_libraries(example_target PRIVATE aes-cpp)
set_target_properties(example_target PROPERTIES OUTPUT_NAME example)

# make example でビルドできるようにエイリアスを作成
add_custom_target(example DEPENDS example_target)

if(BUILD_TESTING)
    set_target_properties(example_target PROPERTIES EXCLUDE_FROM_ALL FALSE)
    add_executable(security_regression tests/SecurityRegression.cpp)
    target_link_libraries(security_regression PRIVATE aes-cpp)
    add_test(NAME security_regression COMMAND security_regression)
    add_executable(software_primitives tests/SoftwarePrimitives.cpp)
    target_link_libraries(software_primitives PRIVATE aes-cpp)
    add_test(NAME software_primitives COMMAND software_primitives)
    add_executable(secret_cleanup tests/SecretCleanup.cpp)
    target_link_libraries(secret_cleanup PRIVATE aes-cpp)
    add_test(NAME secret_cleanup COMMAND secret_cleanup)
    add_test(NAME standard_vectors_and_roundtrips COMMAND example_target)
endif()
