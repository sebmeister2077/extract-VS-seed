# Extracting Vintage Story World Seed from Server Traffic

Small utility script to extract a Vintage Story world seed from captured server traffic.

## What This Does

When a client joins a Vintage Story server, the server currently sends world info to the client, including the seed.  
`find_seed.py` scans a hex dump of the server stream, finds/decompresses packets, and attempts to print the world seed.

## Requirements

- Python 3.9+ (recommended)
- `zstandard` Python package

Install dependency:

```powershell
pip install zstandard
```

## Capture Steps

1. Use any packet interception/sniffing software that can capture the connection between your client and the Vintage Story server.
2. Start capture.
3. Join the server while capture is running.
4. Export/save a hex dump of that session to a text file.

Important:

- Capture the initial join/handshake traffic. The seed is in early server-to-client packets.
- The dump format must match the sample style in `hexdump-tops.txt`.
- Server packet lines are expected to be indented with 4 spaces (as in `hexdump-tops.txt`).

## Usage

Run with your dump file:

```powershell
python .\find_seed.py .\your-hexdump.txt
```

Or run against the included sample:

```powershell
python .\find_seed.py .\hexdump-tops.txt
```

## Expected Output

If successful, output includes something like:

```text
============================================================
	WORLD SEED: 123456789 (signed: 123456789)
============================================================
	Version:     1.xx.x
	World Name:  ...
```

If not found, the script prints:

```text
World info packet not found in the stream!
Make sure the hex dump contains the initial server->client connection handshake.
```

## Notes

- This relies on current network behavior and may break if protocol/encryption changes.
- Use only on traffic you are authorized to capture.
