# CCMS ESP32 — 1P2W Single-Phase Meter & AWS IoT Fleet Provisioning

**Firmware Version:** `v3-GENERAL-FAULTS`

ESP-IDF firmware for a single-phase (1P2W) street-light Central Control and Monitoring System (CCMS) built on ESP32. It reads electrical parameters over RS485 Modbus RTU, syncs time and coordinates via GPS (NMEA), automates street-light switching around local sunrise/sunset, handles AC-to-battery failover, publishes telemetry and faults to AWS IoT Core, and supports remote OTA updates via AWS IoT Jobs.

---

## Features

- **AWS IoT Fleet Provisioning:** Connects using embedded claim certificates and provisions per-device certificates into NVS (`ccms_certs`) via template `cms-fleet-prod`.
- **1P2W Modbus RTU Metering:** Polls voltage, current, active power, apparent power, power factor, frequency, kWh, and kVAh over RS485 (`UART2`, slave `0x05`, function code `0x04`).
- **Astronomical + Load-Aware ON/OFF State:**
  - Automatically turns the dual-coil latching relay ON between local sunset and sunrise (IST, `UTC+05:30`) using GPS or server-set coordinates.
  - Reports `on_off` as `true` whenever **either** the relay is ON **or** measured load current exceeds `0.50 A` (irrespective of schedule timings).
- **Street Light Estimation & Auto-Calibration:** Estimates `no_lights_on` using `90 W` nominal wattage or auto-calibrated per-light current (`s_calib_a`) after 15 s of stable load when `NWSL > 0`.
- **AC Power Failure & Battery Failover:** Switches `POWER_RELAY_PIN` to battery mode when voltage drops below `50 V` (3 consecutive polls) or Modbus goes offline (5 polls), persisting state in NVS.
- **7 General Faults (`evt/<imei>/fault`):** `OV`, `UV`, `OL`, `PFl`, `DO`, `SONF`, and `SOFF` with 5 s publish cooldown and reconnect state sync.
- **Remote Control & OTA:** Supports MQTT commands under `cmd/<imei>/#` and HTTPS OTA firmware updates via AWS IoT Jobs.

---

## Hardware Pinout

| Peripheral / Signal | GPIO | Notes |
| :--- | :---: | :--- |
| RS485 TX (`UART_NUM_2`) | `17` | 9600 baud, 8N1 |
| RS485 RX (`UART_NUM_2`) | `16` | 9600 baud, 8N1 |
| RS485 DE (`RS485_EN_PIN`) | `4` | Active-HIGH for TX |
| GPS TX (`UART_NUM_1`) | `27` | 9600 baud, 8N1 |
| GPS RX (`UART_NUM_1`) | `26` | 9600 baud, 8N1 (NMEA RMC/GGA) |
| Latch Relay SET | `25` | Active-LOW 200 ms pulse |
| Latch Relay RESET | `33` | Active-LOW 200 ms pulse |
| Power Source Relay (`POWER_RELAY_PIN`) | `32` | `0` = AC Adapter, `1` = Battery |
| Door Sensor (`DOOR_PIN`) | `23` | Input with pull-up (`LOW` = Open) |

---

## Modbus Register Map (1P2W, Slave `0x05`, FC `0x04`)

| Parameter | Register (`3xxxx`) | Words | Scale | Unit |
| :--- | :---: | :---: | :---: | :--- |
| Voltage | `30008` | 1 | `0.1` | V |
| Current | `30009` | 1 | `0.01` | A |
| Active Power | `30011` | 1 | `0.001` | kW |
| Power Factor | `30012` | 1 | `0.01` | `0.00–1.00` |
| Frequency | `30013` | 1 | `0.1` | Hz |
| Active Energy | `30015` | 2 (BE uint32) | `0.1` | kWh |
| Apparent Energy | `30017` | 2 (BE uint32) | `0.1` | kVAh |
| Apparent Power | `30025` | 1 | `0.001` | kVA |

---

## Fault Codes (`evt/<imei>/fault`)

Payload format: `{"alarmCode":"<code>","active":true|false}`

| Code | `fault_code` Bit | Condition |
| :--- | :---: | :--- |
| `OV` | Bit `0` | Voltage `> 270 V` |
| `UV` | Bit `1` | `0 V < Voltage < 170 V` (suppressed during `PFl` / battery mode) |
| `OL` | Bit `2` | Current `> 48 A` |
| `SONF` | Bit `4` | Relay ON and Current `< 0.50 A` for 2 consecutive valid polls |
| `PFl` | Bit `5` | 3 consecutive valid `0 V` polls, or battery mode / meter offline |
| `DO` | Bit `6` | Door open (`GPIO 23 == LOW`) |
| `SOFF` | Bit `7` | Relay OFF and Current `>= 0.50 A` |

---

## MQTT Topics

- **Broker:** `mqtts://ccms-iot.liege-microsystems.com:8883`
- **Telemetry (`dt/<imei>`):** Published on connect, on state/schedule changes, and aligned to 15-minute quarter-hour intervals.
- **Faults (`evt/<imei>/fault`):** Published on fault state transitions and reconnect sync.
- **OTA Jobs:** `$aws/things/<imei>/jobs/#` (`operation: "firmware_update"`, `firmwareUrl`, `firmwareVersion`).

### Commands (`cmd/<imei>/#`)

| Topic | Example Payload | Description |
| :--- | :--- | :--- |
| `cmd/<imei>/report` | `{"action":"report"}` | Triggers immediate telemetry publish |
| `cmd/<imei>/control` | `{"relay":"ON"}` or `{"on_off":true,"mode":"auto","nsl":10,"nwsl":10}` | Manual relay control (1-hour override), mode revert, or `NSL`/`NWSL` update |
| `cmd/<imei>/set_nsl` | `{"nsl":10}` | Sets total number of street lights (`NSL`) |
| `cmd/<imei>/set_nwsl` | `{"nwsl":10}` | Sets working street lights (`NWSL`) and resets current calibration |
| `cmd/<imei>/set_schedule` | `{"sun_rise_time":"06:00","sun_set_time":"18:30"}` or `{"mode":"auto"}` | Sets temporary `Server(S)` schedule (auto-reverts after sunrise / day rollover) |
| `cmd/<imei>/set_location` | `{"latitude":12.9716,"longitude":77.5946}` | Overrides GPS coordinates (`78, 98` reverts to hardware GPS) |

---

## Build & Flash (ESP-IDF)

1. Place the required TLS credentials so they are embedded as binary assets:
   - `AmazonRootCA1.pem`
   - `claim_certificate.pem.crt`
   - `claim_private.pem.key`
2. Configure project options via `idf.py menuconfig` (or `sdkconfig.defaults`):
   - `CONFIG_CCMS_WIFI_SSID`
   - `CONFIG_CCMS_WIFI_PASSWORD`
   - `CONFIG_CCMS_WIFI_MAX_RETRY`
   - `CONFIG_DEVICE_IMEI`
   - `CONFIG_FIRMWARE_VERSION`
3. Build, flash, and monitor:
   ```bash
   idf.py set-target esp32
   idf.py build
   idf.py -p <PORT> flash monitor
   ```