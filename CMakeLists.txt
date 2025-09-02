cmake_minimum_required(VERSION 3.20) # Or a newer version known to support C23 well
project(crypto)

set(CMAKE_EXPORT_COMPILE_COMMANDS ON)
set(CMAKE_C_STANDARD 23)
set(SOURCES
  src/main.c
  src/crypto.c
)
add_executable(crypto ${SOURCES})

target_include_directories(crypto PRIVATE include)
if (MSVC)
    target_compile_options(crypto PRIVATE /W4 /WX)
else()
    target_compile_options(crypto PRIVATE -Wall -Wextra -Werror)
endif()

