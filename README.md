# shadebench

The same small download over ShadeNet, regular Tor and a direct connection, started at the same moment.

## Setup

1. Python 3.9+, `curl` and `tor` (`brew install tor` or `apt install tor`).
2. The ShadeNet 0.7.5 client, with your own staked membership on Sepolia:

   ```sh
   curl -fsSL https://raw.githubusercontent.com/dmarzzz/shade-tree-node/main/scripts/install.sh | sh
   shadenet init
   shadenet register-member --identity ~/.config/shadenet/identity.json
   shadenet status --wait
   ```

Use a membership that no other machine is using. Stop any other `shadenet proxy` first.

## Run

```sh
python3 shadebench.py run results.csv      # about 40 minutes with the default config
python3 shadebench.py report results.csv   # table in the terminal, plus report.html
```

`config.json` holds every setting. `SHADENET_BIN`, `SHADENET_PROXY_TOKEN_FILE` and `TOR_SOCKS` override the defaults.

## What it measures

- **Cold:** the first request after starting a new ShadeNet client, against a new Tor circuit. Starting the client and
  loading its member list happen before the clock starts.
- **Warm:** the next four requests, over the same ShadeNet client and the same Tor circuit.
- **Success:** the full payload arrived in time and matches the direct download byte for byte.

Medians use successful requests only, so read them next to the success counts. Expect the same pattern on another
machine, not the same numbers: Tor picks different relays each time, and your distance to them matters.

`results.csv` has one row per attempt: start time, destination IP, payload size and hash, timings, and any error.
