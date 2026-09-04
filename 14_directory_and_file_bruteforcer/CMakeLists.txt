cmake_minimum_required(VERSION 3.20)
project(dirb CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

find_package(CURL REQUIRED)
find_package(Threads REQUIRED)

add_executable(dirb src/main.cpp)
target_link_libraries(dirb PRIVATE CURL::libcurl Threads::Threads)
