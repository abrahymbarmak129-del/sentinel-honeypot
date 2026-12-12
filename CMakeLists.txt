cmake_minimum_required(VERSION 3.16)
project(honeypot-cpp LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

add_executable(honeypot-cpp
    src/main.cpp
    src/util.cpp
    src/config.cpp
    src/logger.cpp
    src/net.cpp
    src/context.cpp
    src/enrich.cpp
    src/service_ssh.cpp
    src/service_http.cpp
    src/service_mysql.cpp
    src/service_redis.cpp
    src/uploader.cpp
    src/feed.cpp
    src/exporter.cpp
    src/control.cpp
)

find_package(Threads REQUIRED)
target_link_libraries(honeypot-cpp PRIVATE Threads::Threads)

if(MSVC)
    target_compile_options(honeypot-cpp PRIVATE /W4 /O2)
else()
    target_compile_options(honeypot-cpp PRIVATE -Wall -Wextra -O2)
endif()

if(WIN32)
    target_link_libraries(honeypot-cpp PRIVATE ws2_32)
endif()
