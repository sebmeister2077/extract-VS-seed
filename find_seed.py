"""Quick seed finder: find the world info packet and print the seed."""
import re, sys, struct
import zstandard as zstd



# USAGE: python .\find_seed.py ".\hexdump-server.txt"

def decode_varint(data, offset):
    result = 0
    shift = 0
    while offset < len(data):
        byte = data[offset]
        result |= (byte & 0x7F) << shift
        offset += 1
        if (byte & 0x80) == 0:
            break
        shift += 7
    return result, offset

def decode_protobuf_fields(data, offset=0, end=None):
    if end is None:
        end = len(data)
    fields = []
    while offset < end:
        try:
            tag, offset = decode_varint(data, offset)
        except:
            break
        field_num = tag >> 3
        wire_type = tag & 0x07
        if wire_type == 0:
            value, offset = decode_varint(data, offset)
            fields.append((field_num, wire_type, value))
        elif wire_type == 1:
            if offset + 8 > end: break
            offset += 8
        elif wire_type == 2:
            length, offset = decode_varint(data, offset)
            if offset + length > end: break
            value = data[offset:offset+length]
            offset += length
            fields.append((field_num, wire_type, value))
        elif wire_type == 5:
            if offset + 4 > end: break
            offset += 4
        else:
            break
    return fields

def try_string(data):
    try:
        s = data.decode('utf-8')
        if all(c.isprintable() or c in '\n\r\t' for c in s):
            return s
    except:
        pass
    return None

def signed_int32(val):
    if val >= 0x80000000:
        return val - 0x100000000
    return val

dump_file = sys.argv[1] if len(sys.argv) > 1 else 'hexdump.txt'
print(f"Reading {dump_file}...")

with open(dump_file, 'r') as f:
    lines = f.readlines()

# Extract server (indented) packets
server_chunks = []
for line in lines:
    m = re.match(r'^    ([0-9A-Fa-f]+)\s+((?:[0-9A-Fa-f]{2}\s+)+)', line.rstrip('\n'))
    if m:
        offset = int(m.group(1), 16)
        hex_bytes = bytes.fromhex(m.group(2).replace(' ', ''))
        server_chunks.append((offset, hex_bytes))

server_chunks.sort(key=lambda x: x[0])
max_end = max(off + len(d) for off, d in server_chunks)
server_data = bytearray(max_end)
for off, d in server_chunks:
    server_data[off:off+len(d)] = d

print(f"Server stream: {len(server_data)} bytes")

# Find all zstd frames
zstd_magic = bytes([0x28, 0xB5, 0x2F, 0xFD])
dctx = zstd.ZstdDecompressor()
found = False

for i in range(len(server_data) - 4):
    if server_data[i:i+4] != zstd_magic:
        continue
    
    if i + 5 > len(server_data):
        continue
    
    fhd = server_data[i + 4]
    fcs_flag = (fhd >> 6) & 3
    single_segment = (fhd >> 5) & 1
    checksum = (fhd >> 2) & 1
    dict_flag = fhd & 3
    
    header_size = 1
    if not single_segment:
        header_size += 1
    header_size += [0, 1, 2, 4][dict_flag]
    
    fcs_sizes = [0, 2, 4, 8]
    if fcs_flag == 0 and single_segment:
        fcs_field_size = 1
    else:
        fcs_field_size = fcs_sizes[fcs_flag]
    header_size += fcs_field_size
    
    block_start = i + 4 + header_size
    if block_start + 3 > len(server_data):
        continue
    
    block_header = int.from_bytes(server_data[block_start:block_start+3], 'little')
    block_size = block_header >> 3
    
    total_frame_size = 4 + header_size + 3 + block_size
    if checksum:
        total_frame_size += 4
    
    frame_end = i + total_frame_size
    if frame_end > len(server_data):
        continue
    
    frame_bytes = bytes(server_data[i:frame_end])
    
    try:
        decompressed = dctx.decompress(frame_bytes)
    except:
        continue
    
    # Check if this contains world info (version string + world name/playstyle)
    if b'surviveandbuild' not in decompressed and b'creative' not in decompressed:
        # Also check for common world config keys
        if b'gameMode' not in decompressed:
            continue
    
    # If gameMode is in there but not as part of a proper world info packet, skip
    # Parse outer protobuf - field 1 should contain the inner world info message
    fields = decode_protobuf_fields(decompressed)
    
    for fn, wt, val in fields:
        if wt != 2:
            continue
        inner = decode_protobuf_fields(val)
        
        # Look for the pattern: field 1 = version string, field 13 = seed
        version_str = None
        world_name = None
        seed_val = None
        map_w = None
        playstyle = None
        savegame_id = None
        gamemode = None
        
        for ifn, iwt, ival in inner:
            if ifn == 1 and iwt == 2:
                s = try_string(ival)
                if s and '.' in s:
                    version_str = s
            elif ifn == 3 and iwt == 2:
                s = try_string(ival)
                if s:
                    world_name = s
            elif ifn == 7 and iwt == 0:
                map_w = ival
            elif ifn == 13 and iwt == 0:
                seed_val = ival
            elif ifn == 16 and iwt == 2:
                s = try_string(ival)
                if s:
                    playstyle = s
            elif ifn == 24 and iwt == 2:
                s = try_string(ival)
                if s:
                    savegame_id = s
            elif ifn == 25 and iwt == 2:
                s = try_string(ival)
                if s:
                    gamemode = s
        
        if seed_val is not None and version_str is not None:
            found = True
            s32 = signed_int32(seed_val)
            print(f"\n{'='*60}")
            print(f"  WORLD SEED: {seed_val} (signed: {s32})")
            print(f"{'='*60}")
            print(f"  Version:     {version_str}")
            if world_name:
                print(f"  World Name:  {world_name}")
            if playstyle:
                print(f"  Playstyle:   {playstyle}")
            if gamemode:
                print(f"  Game Mode:   {gamemode}")
            if map_w:
                print(f"  Map Width:   {map_w}")
            if savegame_id:
                print(f"  Savegame ID: {savegame_id}")
            print()
            break
    if found:
        break

if not found:
    print("\nWorld info packet not found in the stream!")
    print("Make sure the hex dump contains the initial server->client connection handshake.")
