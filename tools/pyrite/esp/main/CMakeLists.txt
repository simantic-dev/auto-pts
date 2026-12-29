idf_component_register(SRCS "main.c"
    PRIV_INCLUDE_DIRS "$ENV{IDF_PATH}/components/bt/host/nimble/nimble/apps/bttester/src/btp"
    PRIV_REQUIRES blecore_nimble bt nvs_flash esp_driver_uart)
