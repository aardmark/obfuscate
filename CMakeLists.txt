cmake_minimum_required(VERSION 3.20) # Or a newer version known to support C23 well
project(crypto)

set(CMAKE_C_STANDARD 23)

add_executable(crypto main.c)
