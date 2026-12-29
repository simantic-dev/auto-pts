cmake_minimum_required(VERSION 3.16)
set(EXTRA_COMPONENT_DIRS "$ENV{ESP_OPEN_RADIO}/components")
include($ENV{IDF_PATH}/tools/cmake/project.cmake)
project(open-radio-btp)
