import struct

def build_frame(size):
    px = [[(0, 0, 0, 0) for _ in range(size)] for _ in range(size)]

    def put(x, y, c):
        if 0 <= x < size and 0 <= y < size:
            px[y][x] = c

    def round_rect(x0, y0, x1, y1, r, c):
        for y in range(y0, y1):
            for x in range(x0, x1):
                dx = dy = 0.0
                if x < x0 + r:
                    dx = (x0 + r - 0.5) - x
                elif x >= x1 - r:
                    dx = x - (x1 - r - 0.5)
                if y < y0 + r:
                    dy = (y0 + r - 0.5) - y
                elif y >= y1 - r:
                    dy = y - (y1 - r - 0.5)
                if dx * dx + dy * dy <= r * r:
                    put(x, y, c)

    def rect(x0, y0, x1, y1, c):
        for y in range(int(y0), int(y1)):
            for x in range(int(x0), int(x1)):
                put(x, y, c)

    s = size
    blue = (24, 96, 208, 255)
    light = (232, 242, 255, 255)
    dark = (46, 72, 120, 255)
    green = (46, 204, 113, 255)

    round_rect(0, 0, s, s, max(2, s * 0.22), blue)
    x0, x1 = int(s * 0.16), int(s * 0.84)
    y0, y1 = int(s * 0.24), int(s * 0.66)
    rect(x0, y0, x1, y1, light)
    rect(x0 + 1, y0 + 1, x1 - 1, y0 + max(2, s * 0.10), dark)
    rect(x0 + max(2, s * 0.08), y0 + max(3, s * 0.18), x1 - max(2, s * 0.08),
         y0 + max(4, s * 0.24), dark)
    # 向下箭头（释放磁盘空间）
    ax = s * 0.5
    stem_w = max(2, int(s * 0.11))
    rect(ax - stem_w / 2, s * 0.64, ax + stem_w / 2, s * 0.78, green)
    tip_y = s * 0.92
    base_y = s * 0.74
    half_w = s * 0.22
    for y in range(int(base_y), int(tip_y) + 1):
        t = (y - base_y) / max(1e-6, tip_y - base_y)
        hw = half_w * (1 - t)
        rect(ax - hw, y, ax + hw + 0.5, y + 1, green)

    header = struct.pack('<IiiHHIIiiII', 40, s, s * 2, 1, 32, 0, 0, 0, 0, 0, 0)
    rows = []
    for y in range(s - 1, -1, -1):
        for x in range(s):
            r, g, b, a = px[y][x]
            rows.append(struct.pack('<BBBB', b, g, r, a))
    mask_row = ((s + 31) // 32) * 4
    return header + b''.join(rows) + b'\x00' * (mask_row * s)


frames = [build_frame(32), build_frame(16)]
out = struct.pack('<HHH', 0, 1, len(frames))
offset = 6 + 16 * len(frames)
for size, data in zip([32, 16], frames):
    out += struct.pack('<BBBBHHII', size, size, 0, 0, 1, 32, len(data), offset)
    offset += len(data)
for data in frames:
    out += data

with open(r'D:\Tools\DiskCleaner\src\icon.ico', 'wb') as f:
    f.write(out)
print('icon.ico generated:', len(out), 'bytes')
