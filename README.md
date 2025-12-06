# Socket Hook Library (Rust)

This library hooks socket APIs (`connect`, `send`, `recv`, `sendto`, `recvfrom`) using `LD_PRELOAD` and allows fault injection based on a JSON configuration.

## Prerequisites

- Rust toolchain (cargo, rustc)
- GCC (for examples)

## Build

1. Build the Rust library:
   ```bash
   cd source
   cargo build --release
   ```
   The shared library will be at `source/target/release/libsock_hook.so`.

2. Build the examples:
   ```bash
   cd example
   mkdir build && cd build
   cmake ..
   make
   ```

## Usage

1. Set the `SOCK_HOOK_CONFIG` environment variable to the path of your `config.json`.
2. Preload the library when running your application.

### Example Scenario

The provided `config.json` is configured to fail the second `send` call from the example client.

**Terminal 1 (Server):**
```bash
cd example/build
./server
```

**Terminal 2 (Client):**
```bash
export SOCK_HOOK_CONFIG=$(pwd)/example/config.json
# Adjust the path to libsock_hook.so as needed
LD_PRELOAD=./source/target/release/libsock_hook.so ./example/build/client
```

## Configuration Format

```json
{
  "scenarios": [
    {
      "api": "send",
      "conditions": {
        "payload_match": {
          "offset": 1,
          "data": "1213141516171819"
        }
      },
      "action": {
        "type": "error",
        "value": "EACCES"
      }
    }
  ]
}
```

### Configuration Details

- **api**: `connect`, `send`, `recv`, `sendto`, `recvfrom`
- **conditions**:
  - `address`: Target IP address (string)
  - `port`: Target port (number)
  - `payload_match`:
    - `offset`: (Optional, default 0) Byte offset to start matching.
    - `data`: Hex string to match. Supports `**` as a wildcard for a full byte.
      - Example: `"12**34"` matches `0x12 0xAA 0x34`, `0x12 0xFF 0x34`, etc.
- **action**:
  - `wait`: `{ "type": "wait", "duration_ms": 1000 }`
  - `error`: `{ "type": "error", "value": "ECONNREFUSED" }`
  - `modify`: `{ "type": "modify", "port": 12345 }` (Currently supports port modification for `connect` and `sendto`)
```
