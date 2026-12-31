// Bluetooth Tester Protocol peripheral for the Pyrite two-radio demo.
#include <stdatomic.h>
#include <stdio.h>
#include <string.h>
#include "driver/uart.h"
#include "esp_mac.h"
#include "esp_system.h"
#include "nvs_flash.h"
#include "nimble/nimble_port.h"
#include "nimble/nimble_port_freertos.h"
#include "host/ble_hs.h"
#include "host/ble_sm.h"
#include "services/gap/ble_svc_gap.h"
#include "services/gatt/ble_svc_gatt.h"
#include "blecore_nimble.h"
#include "btp_core.h"
#include "btp_gap.h"

enum { CORE = 0, GAP = 1, NO_INDEX = 0xff, STATUS = 0, FAILED = 1, UNKNOWN_CMD = 2 };
struct __attribute__((packed)) header {
    uint8_t service, opcode, index;
    uint16_t len;
};

// UART0 is reserved for logs. Send each frame in one write so GAP events
// from the NimBLE task cannot interrupt command responses on UART1.
static void send_frame(uint8_t service, uint8_t opcode, uint8_t index,
                       const void *payload, uint16_t len)
{
    struct header h = {service, opcode, index, len};
    uint8_t frame[sizeof(h) + sizeof(struct btp_gap_read_controller_info_rp)];
    assert(len <= sizeof(frame) - sizeof(h));
    memcpy(frame, &h, sizeof(h));
    if (len) {
        memcpy(frame + sizeof(h), payload, len);
    }
    uart_write_bytes(UART_NUM_1, frame, sizeof(h) + len);
}

#define BASE_SETTINGS (BIT(BTP_GAP_SETTINGS_BONDABLE) | BIT(BTP_GAP_SETTINGS_LE) | BIT(BTP_GAP_SETTINGS_POWERED) | BIT(BTP_GAP_SETTINGS_CONNECTABLE))
#define ADVERTISING BIT(BTP_GAP_SETTINGS_ADVERTISING)

static uint32_t settings(void)
{
    return BASE_SETTINGS | (ble_gap_adv_active() ? ADVERTISING : 0);
}

// Reuse the fresh, synthetic Device Name as the expected value. No secrets on either link.
static int read_name(uint16_t conn, uint16_t attr, struct ble_gatt_access_ctxt *ctxt, void *arg)
{
    const char *name = ble_svc_gap_device_name();
    return os_mbuf_append(ctxt->om, name, strlen(name)) ? BLE_ATT_ERR_INSUFFICIENT_RES : 0;
}

#define RADIO_UUID(id) BLE_UUID128_DECLARE(id, 0, 0, 0, 0, 0, 0, 0, 0, 0x65, 0x6c, 0x62, 0x6e, 0x65, 0x70, 0x6f)

static atomic_bool connected;
static uint16_t encrypted_handle;
static const struct ble_gatt_svc_def services[] = {
    {
        .type = BLE_GATT_SVC_TYPE_PRIMARY,
        .uuid = RADIO_UUID(1),
        .characteristics = (struct ble_gatt_chr_def[]) {
            { .uuid = RADIO_UUID(2), .access_cb = read_name, .val_handle = &encrypted_handle,
              .flags = BLE_GATT_CHR_F_READ | BLE_GATT_CHR_F_READ_ENC | BLE_GATT_CHR_F_NOTIFY },
            { .uuid = RADIO_UUID(4), .access_cb = read_name,
              .flags = BLE_GATT_CHR_F_READ | BLE_GATT_CHR_F_READ_ENC | BLE_GATT_CHR_F_READ_AUTHEN },
            { 0 },
        },
    },
    { 0 },
};

static int gap_event(struct ble_gap_event *event, void *arg)
{
    if (event->type == BLE_GAP_EVENT_CONNECT) {
        uint32_t current = settings();
        send_frame(GAP, BTP_GAP_EV_NEW_SETTINGS, 0, &current, sizeof(current));
        struct ble_gap_conn_desc d;
        if (!event->connect.status && !ble_gap_conn_find(event->connect.conn_handle, &d)) {
            ble_addr_t peer;
            connected = true;
            int count = 0;
            int rc = ble_store_util_bonded_peers(&peer, &count, 1);
            int known = rc ? -1 : count == 1 && !ble_addr_cmp(&peer, &d.peer_id_addr);
            printf("SEC: known_peer=%d\n", known);
            struct btp_gap_device_connected_ev ev = {
                .address = d.peer_ota_addr, .conn_itvl = d.conn_itvl,
                .conn_latency = d.conn_latency, .supervision_timeout = d.supervision_timeout,
            };
            send_frame(GAP, BTP_GAP_EV_DEVICE_CONNECTED, 0, &ev, sizeof(ev));
        }
    } else if (event->type == BLE_GAP_EVENT_PASSKEY_ACTION) {
        struct ble_gap_conn_desc d;
        if (event->passkey.params.action == BLE_SM_IOACT_NUMCMP &&
            !ble_gap_conn_find(event->passkey.conn_handle, &d)) {
            puts("SEC: numeric comparison");
            struct btp_gap_passkey_confirm_req_ev ev = {
                .address = d.peer_ota_addr, .passkey = event->passkey.params.numcmp,
            };
            send_frame(GAP, BTP_GAP_EV_PASSKEY_CONFIRM_REQ, 0, &ev, sizeof(ev));
        }
    } else if (event->type == BLE_GAP_EVENT_REPEAT_PAIRING) {
        puts("SEC: repeat pairing refused");
        return BLE_GAP_REPEAT_PAIRING_IGNORE;
    } else if (event->type == BLE_GAP_EVENT_SUBSCRIBE && event->subscribe.attr_handle == encrypted_handle
               && event->subscribe.cur_notify) {
        if (event->subscribe.reason == BLE_GAP_SUBSCRIBE_REASON_RESTORE) {
            puts("SEC: subscription restored");
        } else if (event->subscribe.reason == BLE_GAP_SUBSCRIBE_REASON_WRITE) {
            puts("SEC: subscription written");
        }
    } else if (event->type == BLE_GAP_EVENT_ENC_CHANGE) {
        struct ble_gap_conn_desc d;
        if (!event->enc_change.status && !ble_gap_conn_find(event->enc_change.conn_handle, &d)
                && d.sec_state.encrypted) {
            printf("SEC: encrypted bonded=%d\n", d.sec_state.bonded);
            uint8_t level = 2;
            if (d.sec_state.authenticated) {
                level = ble_hs_cfg.sm_sc_only && d.sec_state.key_size == 16 ? 4 : 3;
            }
            struct btp_gap_sec_level_changed_ev ev = { .address = d.peer_ota_addr, .level = level };
            send_frame(GAP, BTP_GAP_EV_SEC_LEVEL_CHANGED, 0, &ev, sizeof(ev));
        }
    } else if (event->type == BLE_GAP_EVENT_DISCONNECT) {
        connected = false;
        const ble_addr_t *peer = &event->disconnect.conn.peer_ota_addr;
        send_frame(GAP, BTP_GAP_EV_DEVICE_DISCONNECTED, 0, peer, sizeof(*peer));
    }
    return 0;
}

// Support one Complete Local Name, no scan response, unlimited duration
// and the public identity address. Reject other requests explicitly.
static int advertise(const uint8_t *p, size_t len)
{
    if (len < 10 || len > 35 || p[0] != len - 7 || p[1] || p[2] != BLE_HS_ADV_TYPE_COMP_NAME ||
        p[3] != len - 9 || memchr(p + 4, 0, p[3]) ||
        memcmp(p + len - 5, "\xff\xff\xff\xff\x00", 5) || ble_gap_adv_active()) {
        return -1;
    }
    char name[27] = {0};
    memcpy(name, p + 4, p[3]);
    struct ble_hs_adv_fields fields = {
        .flags = BLE_HS_ADV_F_DISC_GEN | BLE_HS_ADV_F_BREDR_UNSUP,
        .name = p + 4, .name_len = p[3], .name_is_complete = 1,
    };
    struct ble_gap_adv_params params = {
        .conn_mode = BLE_GAP_CONN_MODE_UND, .disc_mode = BLE_GAP_DISC_MODE_GEN,
    };
    if (ble_svc_gap_device_name_set(name) || ble_gap_adv_set_fields(&fields)) {
        return -1;
    }
    return ble_gap_adv_start(BLE_OWN_ADDR_PUBLIC, NULL, BLE_HS_FOREVER, &params, gap_event, NULL);
}

static void command(struct header h, const uint8_t *data)
{
    static bool registered;
    uint8_t error = FAILED;
    if (h.service == CORE && h.index == NO_INDEX) {
        if (h.opcode == BTP_CORE_READ_SUPPORTED_SERVICES && !h.len) {
            uint8_t services = BIT(CORE) | BIT(GAP);
            return send_frame(CORE, h.opcode, h.index, &services, sizeof(services));
        }
        if (h.opcode == BTP_CORE_REGISTER_SERVICE && h.len == 1 && data[0] == GAP && !registered) {
            registered = true;
            return send_frame(CORE, h.opcode, h.index, NULL, 0);
        }
    } else if (h.service == GAP && registered) {
        if (h.opcode == BTP_GAP_READ_SUPPORTED_COMMANDS && !h.len && h.index == NO_INDEX) {
            uint32_t commands = BIT(BTP_GAP_READ_SUPPORTED_COMMANDS) | BIT(BTP_GAP_READ_CONTROLLER_INFO) |
                                BIT(BTP_GAP_START_ADVERTISING) | BIT(BTP_GAP_STOP_ADVERTISING) |
                                BIT(BTP_GAP_DISCONNECT) | BIT(BTP_GAP_RESET) | BIT(BTP_GAP_UNPAIR) |
                                BIT(BTP_GAP_SET_IO_CAP) | BIT(BTP_GAP_PASSKEY_CONFIRM);
            return send_frame(GAP, h.opcode, h.index, &commands, sizeof(commands));
        }
        if (h.index == 0 && h.opcode == BTP_GAP_READ_CONTROLLER_INFO && !h.len) {
            struct btp_gap_read_controller_info_rp info = {
                .supported_settings = BASE_SETTINGS | ADVERTISING, .current_settings = settings(),
            };
            strlcpy((char *)info.name, ble_svc_gap_device_name(), sizeof(info.name));
            if (!ble_hs_id_copy_addr(BLE_ADDR_PUBLIC, info.address, NULL)) {
                return send_frame(GAP, h.opcode, 0, &info, sizeof(info));
            }
        } else if (h.index == 0 && h.opcode == BTP_GAP_SET_IO_CAP && h.len == 1 &&
                   data[0] == BTP_GAP_IO_CAP_DISPLAY_YESNO && !ble_gap_adv_active() && !connected) {
            // The tester uses DisplayYesNo only for authenticated Secure Connections.
            ble_hs_cfg.sm_io_cap = BLE_HS_IO_DISPLAY_YESNO;
            ble_hs_cfg.sm_mitm = 1;
            ble_hs_cfg.sm_sc_only = 1;
            return send_frame(GAP, h.opcode, 0, NULL, 0);
        } else if (h.index == 0 && h.opcode == BTP_GAP_PASSKEY_CONFIRM &&
                   h.len == sizeof(struct btp_gap_passkey_confirm_cmd) && data[sizeof(ble_addr_t)] <= 1) {
            ble_addr_t peer;
            struct ble_gap_conn_desc d;
            memcpy(&peer, data, sizeof(peer));
            struct ble_sm_io io = { .action = BLE_SM_IOACT_NUMCMP, .numcmp_accept = data[sizeof(peer)] };
            if (!ble_gap_conn_find_by_addr(&peer, &d) && !ble_sm_inject_io(d.conn_handle, &io)) {
                return send_frame(GAP, h.opcode, 0, NULL, 0);
            }
        } else if (h.index == 0 && h.opcode == BTP_GAP_UNPAIR && !connected && h.len == sizeof(ble_addr_t)) {
            ble_addr_t peer;
            memcpy(&peer, data, sizeof(peer));
            if (!ble_gap_unpair(&peer)) {
                puts("SEC: bond deleted");
                return send_frame(GAP, h.opcode, 0, NULL, 0);
            }
        } else if (h.index == 0 && h.opcode == BTP_GAP_RESET && !h.len && !connected && !ble_gap_adv_active()) {
            send_frame(GAP, h.opcode, 0, NULL, 0);
            ESP_ERROR_CHECK(uart_wait_tx_done(UART_NUM_1, pdMS_TO_TICKS(500)));
            esp_restart();
        } else if (h.index == 0 && h.opcode == BTP_GAP_DISCONNECT && h.len == sizeof(ble_addr_t)) {
            struct ble_gap_conn_desc d;
            ble_addr_t peer;
            memcpy(&peer, data, sizeof(peer));
            if (!ble_gap_conn_find_by_addr(&peer, &d) && !ble_gap_terminate(d.conn_handle, BLE_ERR_REM_USER_CONN_TERM)) {
                return send_frame(GAP, h.opcode, 0, NULL, 0);
            }
        } else if (h.index == 0 && (h.opcode == BTP_GAP_START_ADVERTISING ||
                                   (h.opcode == BTP_GAP_STOP_ADVERTISING && !h.len))) {
            int rc = h.opcode == BTP_GAP_START_ADVERTISING ? advertise(data, h.len) : ble_gap_adv_stop();
            if (!rc) {
                uint32_t current = settings();
                return send_frame(GAP, h.opcode, 0, &current, sizeof(current));
            }
        } else {
            error = UNKNOWN_CMD;
        }
    }
    send_frame(h.service, STATUS, h.index, &error, 1);
}

static void receive(void *data, size_t len)
{
    uint8_t *dst = data;
    while (len) {
        int n = uart_read_bytes(UART_NUM_1, dst, len, portMAX_DELAY);
        if (n < 0) {
            abort();
        }
        dst += n;
        len -= n;
    }
}

static TaskHandle_t tester;

static void ready(void)
{
    // Discard any bytes sampled during pin setup before accepting BTP frames.
    ESP_ERROR_CHECK(uart_flush_input(UART_NUM_1));
    send_frame(CORE, BTP_CORE_EV_IUT_READY, NO_INDEX, NULL, 0);
    xTaskNotifyGive(tester);
}

static void host_task(void *arg)
{
    nimble_port_run();
    nimble_port_freertos_deinit();
}

void app_main(void)
{
    const uart_config_t uart = {
        .baud_rate = 115200, .data_bits = UART_DATA_8_BITS, .parity = UART_PARITY_DISABLE,
        .stop_bits = UART_STOP_BITS_1, .flow_ctrl = UART_HW_FLOWCTRL_DISABLE,
        .source_clk = UART_SCLK_DEFAULT,
    };
    ESP_ERROR_CHECK(uart_param_config(UART_NUM_1, &uart));
    ESP_ERROR_CHECK(uart_set_pin(UART_NUM_1, 4, 5, UART_PIN_NO_CHANGE, UART_PIN_NO_CHANGE));
    ESP_ERROR_CHECK(uart_driver_install(UART_NUM_1, 512, 512, 0, NULL, 0));
    ESP_ERROR_CHECK(uart_set_rx_full_threshold(UART_NUM_1, 1));
    ESP_ERROR_CHECK(nvs_flash_init());
    uint8_t address[6];
    ESP_ERROR_CHECK(esp_read_mac(address, ESP_MAC_BT));
    ESP_ERROR_CHECK(blecore_nimble_init(address));
    ESP_ERROR_CHECK(nimble_port_init());
    ble_hs_cfg.sync_cb = ready;
    if (esp_reset_reason() == ESP_RST_SW) {
        puts("SEC: software restart");
    }
    // Default to Just Works until the tester requests numeric comparison.
    ble_hs_cfg.sm_io_cap = BLE_HS_IO_NO_INPUT_OUTPUT;
    ble_hs_cfg.sm_bonding = 1;
    ble_hs_cfg.sm_our_key_dist = BLE_SM_PAIR_KEY_DIST_ENC | BLE_SM_PAIR_KEY_DIST_ID;
    ble_hs_cfg.sm_their_key_dist = BLE_SM_PAIR_KEY_DIST_ENC | BLE_SM_PAIR_KEY_DIST_ID;
    ble_hs_cfg.sm_mitm = 0;
    ble_hs_cfg.sm_sc = 1;
    ble_svc_gap_init();
    ble_svc_gatt_init();
    ESP_ERROR_CHECK(ble_gatts_count_cfg(services));
    ESP_ERROR_CHECK(ble_gatts_add_svcs(services));
    tester = xTaskGetCurrentTaskHandle();
    nimble_port_freertos_init(host_task);
    ulTaskNotifyTake(pdTRUE, portMAX_DELAY);

    for (;;) {
        struct header h;
        uint8_t data[35];
        receive(&h, sizeof(h));
        if (h.len > sizeof(data)) {
            for (unsigned i = 0; i < h.len; ++i) {
                receive(data, 1);
            }
            uint8_t error = FAILED;
            send_frame(h.service, STATUS, h.index, &error, 1);
            continue;
        }
        receive(data, h.len);
        command(h, data);
    }
}
