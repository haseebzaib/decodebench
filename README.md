# DecodeBench

Decoders for firmware engineers. Everything runs in the browser.

- **HardFault decoder:** Cortex-M fault registers, Zephyr logs and GDB dumps
- **AT command decoder:** LTE-M and NB-IoT registration, reject causes, PSM, eDRX and signal
- **Modbus and SunSpec decoder:** RTU, TCP and ASCII frames, exceptions, byte orders, all public SunSpec models
- **UART settings decoder:** baud rate, parity and inversion from garbage bytes or from edge times
- **TLS error decoder:** Mbed TLS, ESP-TLS, PSA and OpenSSL codes, alerts and certificate flags
- **Device certificate checker:** key match, chain, TLS use and C export
- **MCUboot image checker:** header, hash, signature, example keys and slot state

## Run it locally

```sh
git clone https://github.com/haseebzaib/decodebench
cd decodebench/public
python3 -m http.server 8000
```

Open http://localhost:8000. Opening the HTML files directly does not work, because browsers block JavaScript modules on `file://`.

## Change it

- `public/js/fault.js`, `modem.js`, `modbus.js`, `sunspec.js`, `uart.js`, `tls.js`, `x509.js`, `mcuboot.js`: the decoders, with no page code in them
- `public/js/sunspec-models.js`, `tls-codes.js`, `mcuboot-keys.js`: tables made by `tools/make_data.py` from the official sources
- `public/js/page-*.js`, `public/css/site.css`: the pages
- `pages/`: page text. Run `node tools/build.mjs` after editing.

`public/` is the finished site and is committed, so the host does not need a build step.

## Test it

```sh
node --test tests/*.test.mjs
```

Needs Node 20 or newer. To create the test data again:

- `sh tests/qemu/run.sh` causes real faults on emulated Cortex-M3, M4 and M33 cores (needs `gcc-arm-none-eabi` and `qemu-system-arm`)
- `tests/zephyr` is the Zephyr app that made the logs in `tests/logs/zephyr`
- `tests/review.test.mjs`, `tests/retest.test.mjs` and `tests/qa.test.mjs` hold one test per finding of the accuracy reviews, and `tests/rules.test.mjs` and `tests/input.test.mjs` check the rules behind them
- `python3 tests/dumps/make.py` prints bytes with xxd, hexdump and od, and checks HEX files with the Python package intelhex
- `python3 tests/modbus/make.py <sunspec/models>` creates frames with pymodbus and register values with pysunspec2
- `python3 tests/uart/make.py` simulates UART receivers with clock error, pauses and framing errors
- `sh tests/mcuboot/make.sh <mcuboot>` signs images with imgtool and saves the answers of `imgtool verify`
- `tests/tls/strerror.c` prints what `mbedtls_strerror()` says for every code; `strerror.json` is a selection
- `python3 tests/compare_openssl.py` compares every certificate field with OpenSSL (needs `cryptography`, `cryptography_vectors` and `certifi`)
- `python3 tests/make_certs.py` creates certificates and the OpenSSL answers (needs `cryptography`)

The keys in `tests/certs`, `tests/mcuboot` and `public/js/samples.js` are examples and protect nothing. The tables from SunSpec, Mbed TLS, ESP-IDF, OpenSSL and MCUboot are under the Apache License 2.0, see `public/licenses`.

## Publish it

Cloudflare Pages: connect this repository, leave the build command empty, and set the output directory to `public`.

After connecting a domain, run this once and commit the result. It adds canonical links and a sitemap:

```sh
SITE_URL=https://your-domain.com node tools/build.mjs
```
