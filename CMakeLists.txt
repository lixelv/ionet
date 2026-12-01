cmake_minimum_required(VERSION 3.20)
project(ionet VERSION 2.1.0 LANGUAGES CXX)

include(GNUInstallDirs)
include(CMakePackageConfigHelpers)

set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

find_package(Threads REQUIRED)

add_library(ionet INTERFACE)
add_library(ionet::ionet ALIAS ionet)
target_compile_features(ionet INTERFACE cxx_std_23)
target_include_directories(ionet INTERFACE
  $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
  $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>
)
target_link_libraries(ionet INTERFACE Threads::Threads)

# ---- install / find_package(ionet) ------------------------------------------

install(DIRECTORY include/ DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})
install(TARGETS ionet EXPORT ionetTargets)
install(EXPORT ionetTargets
  NAMESPACE ionet::
  DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/ionet
)
configure_package_config_file(cmake/ionetConfig.cmake.in
  ${CMAKE_CURRENT_BINARY_DIR}/ionetConfig.cmake
  INSTALL_DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/ionet
)
write_basic_package_version_file(
  ${CMAKE_CURRENT_BINARY_DIR}/ionetConfigVersion.cmake
  COMPATIBILITY SameMajorVersion
  ARCH_INDEPENDENT
)
install(FILES
  ${CMAKE_CURRENT_BINARY_DIR}/ionetConfig.cmake
  ${CMAKE_CURRENT_BINARY_DIR}/ionetConfigVersion.cmake
  DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/ionet
)

# ---- tests and examples (only when ionet is the top-level project) ----------

if(PROJECT_IS_TOP_LEVEL)
  option(IONET_BUILD_TESTS "Build ionet tests" ON)
  option(IONET_BUILD_EXAMPLES "Build ionet examples" OFF)
  option(IONET_WERROR "Treat warnings as errors" OFF)
  set(IONET_SANITIZE "" CACHE STRING
      "Sanitizers for tests and examples, e.g. address,undefined or thread")

  function(ionet_target_setup target)
    target_link_libraries(${target} PRIVATE ionet::ionet)
    target_compile_options(${target} PRIVATE -Wall -Wextra -Wpedantic
      $<$<BOOL:${IONET_WERROR}>:-Werror>)
    if(IONET_SANITIZE)
      target_compile_options(${target} PRIVATE
        -fsanitize=${IONET_SANITIZE} -fno-sanitize-recover=all
        -fno-omit-frame-pointer)
      target_link_options(${target} PRIVATE -fsanitize=${IONET_SANITIZE})
    endif()
  endfunction()

  if(IONET_BUILD_TESTS)
    enable_testing()
    foreach(name serialize crypto huffman lz4 deflate session system)
      add_executable(test_${name} tests/${name}_test.cpp)
      ionet_target_setup(test_${name})
      add_test(NAME ${name} COMMAND test_${name})
      set_tests_properties(${name} PROPERTIES TIMEOUT 300)
    endforeach()

    add_executable(test_link tests/link_test.cpp tests/link_a.cpp)
    ionet_target_setup(test_link)
    add_test(NAME link COMMAND test_link)
  endif()

  if(IONET_BUILD_EXAMPLES)
    foreach(name server client)
      add_executable(example_${name} example/${name}.cpp)
      ionet_target_setup(example_${name})
    endforeach()
  endif()
endif()
