# Builds against an installed ionet via find_package (used by CI).
cmake_minimum_required(VERSION 3.20)
project(ionet_consumer LANGUAGES CXX)
find_package(ionet 2 REQUIRED CONFIG)
add_executable(consumer main.cpp)
target_link_libraries(consumer PRIVATE ionet::ionet)
