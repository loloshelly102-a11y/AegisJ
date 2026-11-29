# Portable CMake build for the AegisJ native root of trust (ITEM A).
# Windows: cmake -S native -B native/build-cmake -DJNI_HOME="C:/Program Files/Eclipse Adoptium/jdk-25.0.4.101-hotspot"
# POSIX:   cmake -S native -B native/build-cmake -DJNI_HOME="$JAVA_HOME"
cmake_minimum_required(VERSION 3.16)
project(aegisj_native LANGUAGES C)

find_package(JNI REQUIRED)
add_library(aegisj SHARED aegisj_native.c)
target_include_directories(aegisj PRIVATE ${JNI_INCLUDE_DIRS})
set_target_properties(aegisj PROPERTIES
    OUTPUT_NAME aegisj
    C_STANDARD 11
    POSITION_INDEPENDENT_CODE ON)
