#!/usr/bin/env python3
# -*- coding: utf-8 -*-
r"""
zmd_metadata_restore.py — 《明日方舟：终末地》(Endfield / zmd) IL2CPP v29 metadata 一把梭还原工具

功能：
  1. 自动识别原始文件布局（终末地自定义 v29：33 对表头 + 92B TypeDef；或官方标准 v29：31 对表头 + 88B TypeDef）。
  2. 自动发现 string / stringLiteral / TypeDef / MethodDef / FieldDef 表（不写死表文件偏移，跨小版本更稳健）。
  3. 重排为官方 Perfare Il2CppDumper 兼容的标准 v29 metadata（31 对表头 + 88B TypeDef，原有数据偏移保持不变）。
  4. 严格自检后才写盘；输入文件只读（运行前后 SHA256 比对确保原文件未被触碰）；拒绝输出到游戏目录内。
  5. 可选 --dumper 真·一条龙：自动在 GameAssembly.dll 中定位 CodeRegistration / MetadataRegistration，
     调用定制版 Il2CppDumper（支持命令行传注册表地址、禁用 PELoader LoadLibrary）导出 dump.cs / script.json / DummyDll 等，
     并自动按函数体是否含 TVM 跳转生成 script_plain.json 与 tvm_internal_methods.txt。

仅使用 Python 标准库（Python 3.8+）。

示例：
  # 最简一把梭：只还原 metadata
  python zmd_metadata_restore.py

  # 指定游戏目录与输出目录
  python zmd_metadata_restore.py --game-dir "E:\Endfield Game" --out-dir "D:\zmd_out"

  # 还原 metadata + 自动定位注册表 + 跑 Il2CppDumper + TVM 过滤（全套一条命令）
  python zmd_metadata_restore.py --dumper
"""

import argparse
import hashlib
import json
import mmap
import os
import re
import shutil
import struct
import subprocess
import sys
import time

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(SCRIPT_DIR)

DEFAULT_GAME_DIR = r"E:\Endfield Game"
# Portable defaults inside this repo (outside game dir):
DEFAULT_OUT_DIR = os.path.join(REPO_ROOT, "zmd_restore_out")


def _default_dumper_exe():
    candidates = [
        os.path.join(REPO_ROOT, "build_out", "Il2CppDumper.exe"),
        os.path.join(REPO_ROOT, "Il2CppDumper", "bin", "Release", "net9.0", "Il2CppDumper.exe"),
    ]
    for p in candidates:
        if os.path.isfile(p):
            return p
    return candidates[0]


DEFAULT_DUMPER_EXE = _default_dumper_exe()
META_REL_PATH = os.path.join("Endfield_Data", "il2cpp_data", "Metadata", "global-metadata.dat")
GAME_DLL_REL = "GameAssembly.dll"


def log(msg):
    print(msg, flush=True)


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(4 * 1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def is_under_dir(child_path, parent_dir):
    child = os.path.normcase(os.path.abspath(child_path))
    parent = os.path.normcase(os.path.abspath(parent_dir))
    return child == parent or child.startswith(parent.rstrip("\\/") + os.sep)


class MetadataTables:
    """Auto-discover IL2CPP v29 metadata tables from header pairs + token/string invariants."""

    def __init__(self, path):
        self.path = path
        self.f = open(path, "rb")
        self.md = mmap.mmap(self.f.fileno(), 0, access=mmap.ACCESS_READ)
        self.msize = len(self.md)
        magic, ver = struct.unpack_from("<II", self.md, 0)
        if magic != 0xFAB11BAF:
            raise ValueError(f"不是 IL2CPP metadata 文件（magic=0x{magic:08X}，期望 0xFAB11BAF）")
        if ver != 29:
            raise ValueError(f"metadata 版本为 {ver}，本脚本针对 v29 设计")

        # 1. stringLiteral is always the first data table right after header.
        candidates = []
        for i in range(40):
            off, sz = struct.unpack_from("<ii", self.md, 8 + i * 8)
            if 64 <= off <= 1024 and sz > 0 and off + sz <= self.msize and sz % 8 == 0:
                # Check first item looks like {length, dataIndex}: typically {0, 0} (empty literal) or small length
                l0, d0 = struct.unpack_from("<Ii", self.md, off)
                if 0 <= l0 < 1024 and d0 == 0:
                    candidates.append((off, sz, i))
        if not candidates:
            raise ValueError("无法定位 stringLiteral 表以确定表头边界")
        sl_off, sl_sz, sl_pair_idx = min(candidates, key=lambda x: x[0])
        self.sl = (sl_off, sl_sz)
        header_size = sl_off
        if (header_size - 8) % 8 != 0:
            raise ValueError(f"表头大小异常: {header_size}")
        self.header_pair_count = (header_size - 8) // 8
        self.header_size = header_size

        self.pairs = [struct.unpack_from("<II", self.md, 8 + i * 8) for i in range(self.header_pair_count)]

        # 2. stringLiteralData follows stringLiteral (contiguous in file)
        ld_off = sl_off + sl_sz
        self.ld = self._pair_at(ld_off, sl_pair_idx + 1)
        # Validate stringLiteral lengths/dataIndex against stringLiteralData
        sl_cnt = sl_sz // 8
        ld_sz = self.ld[1]
        max_end = 0
        for i in range(0, sl_cnt, max(1, sl_cnt // 200)):
            ln, di = struct.unpack_from("<Ii", self.md, sl_off + i * 8)
            if ln < 0 or di < 0 or di + ln > ld_sz:
                raise ValueError(f"stringLiteral 与 stringLiteralData 长度校验失败（索引 {i}）")
            max_end = max(max_end, di + ln)
        log(f"  [识别] stringLiteral: {sl_cnt} 条 @ {sl_off}；stringLiteralData: {ld_sz} 字节 @ {ld_off}")

        # 3. string pool follows stringLiteralData
        str_off = ld_off + ld_sz
        self.str_pair = self._pair_at(str_off, None, require_exact_offset=True)
        self.str_off, self.str_sz = str_off, self.str_pair[1]
        log(f"  [识别] string 字符串池: {self.str_sz} 字节 @ {self.str_off}")

        # 4. Discover TypeDef / MethodDef / FieldDef via token tag + strict string-start nameIndex
        self.td = self._discover_token_table(0x02, allow_small=True)
        self.td_stride = self.td["stride"]
        self.td_count = self.td["count"]
        self.m_tbl = self._discover_token_table(0x06, allowed_strides=(32,))
        self.f_tbl = self._discover_token_table(0x04, allowed_strides=(12,))

        self.m_count = self.m_tbl["count"]
        self.f_count = self.f_tbl["count"]

        log(f"  [识别] TypeDef: {self.td_count} 项, stride={self.td_stride}, 表偏移=0x{self.td['off']:X}, token@+{self.td['tok_rel']}")
        log(f"  [识别] MethodDef: {self.m_count} 项, stride={self.m_tbl['stride']}, 表偏移=0x{self.m_tbl['off']:X}, token@+{self.m_tbl['tok_rel']}, name@+{self.m_tbl['nm_rel']}")
        log(f"  [识别] FieldDef: {self.f_count} 项, stride={self.f_tbl['stride']}, 表偏移=0x{self.f_tbl['off']:X}, token@+{self.f_tbl['tok_rel']}, name@+{self.f_tbl['nm_rel']}")

        # Already-standard iff TypeDef is 88B with token at +84 and header has at least the 31 stock pairs.
        # (Our restored files keep 272-byte header physical length = 31 pairs + 16B zero pad, which stock readers ignore.)
        self.is_stock_layout = (self.header_pair_count >= 31 and self.td_stride == 88 and self.td["tok_rel"] == 84)
        log(f"  [判定] 当前布局: {'官方标准 v29（无需重排）' if self.is_stock_layout else '终末地自定义 v29（需要重排还原）'}")

    def _pair_at(self, expected_off, hint_idx, require_exact_offset=False):
        if hint_idx is not None and hint_idx < len(self.pairs):
            o, s = self.pairs[hint_idx]
            if o == expected_off and s > 0 and o + s <= self.msize:
                return (o, s)
        for o, s in self.pairs:
            if o == expected_off and s > 0 and o + s <= self.msize:
                return (o, s)
        raise ValueError(f"未找到偏移为 {expected_off} 的预期数据表")

    def pstr_strict(self, idx):
        if idx < 0 or idx >= self.str_sz:
            return None
        if idx != 0 and self.md[self.str_off + idx - 1] != 0:
            return None
        pos = self.str_off + idx
        end = self.md.find(b"\x00", pos, self.str_off + self.str_sz)
        if end < 0 or end - pos > 250:
            return None
        raw = self.md[pos:end]
        try:
            t = raw.decode("utf-8")
            if t and all(32 <= ord(c) < 127 for c in t):
                return t
        except Exception:
            pass
        return None

    def _discover_token_table(self, tag_byte, allowed_strides=None, allow_small=False):
        best = None
        min_sz = 10000 if allow_small else 100000
        strides = allowed_strides or tuple(range(84, 100, 4))
        for pi, (off, sz) in enumerate(self.pairs):
            if sz < min_sz or off + sz > self.msize:
                continue
            for stride in strides:
                if sz % stride != 0:
                    continue
                cnt = sz // stride
                sample_bases = [off + min(cnt - 1, (k * cnt) // 100) * stride for k in range(100)]
                # Find token column (any 4-byte slot containing tag_byte << 24 tokens)
                tok_rels = []
                for rel in range(0, stride, 4):
                    hits = sum(1 for b in sample_bases if ((struct.unpack_from("<I", self.md, b + rel)[0] >> 24) == tag_byte and (struct.unpack_from("<I", self.md, b + rel)[0] & 0xFFFFFF) != 0))
                    if hits >= 98:
                        tok_rels.append(rel)
                if not tok_rels:
                    continue
                tok_rel = tok_rels[0]
                # Find nameIndex column (strict string-pool start)
                nm_rel = None
                for rel in range(0, stride, 4):
                    if rel == tok_rel:
                        continue
                    hits = 0
                    for b in sample_bases:
                        s = self.pstr_strict(struct.unpack_from("<i", self.md, b + rel)[0])
                        if s and (s[0].isalpha() or s[0] in "_<."):
                            hits += 1
                    if hits >= 95:
                        nm_rel = rel
                        break
                if nm_rel is None:
                    continue
                cand = {"pair": pi, "off": off, "size": sz, "count": cnt, "stride": stride, "tok_rel": tok_rel, "nm_rel": nm_rel}
                # Prefer larger count (TypeDef table vs any incidental match)
                if best is None or cnt > best["count"]:
                    best = cand
        if not best:
            raise ValueError(f"自动定位 token 前缀 0x{tag_byte:02X} 的元数据表失败")
        return best

    def close(self):
        self.md.close()
        self.f.close()


def convert_custom_to_stock(mt: MetadataTables, dst_path):
    """Convert custom TypeDef stride (92) -> stock 88 and header pairs (33 -> 31)."""
    if mt.header_pair_count < 31:
        raise ValueError(f"表头组数 {mt.header_pair_count} 少于标准 31 对，不支持")

    raw_view = mt.md
    td_off = mt.td["off"]
    td_stride = mt.td_stride
    td_count = mt.td_count

    # Dynamically find method_count / field_count ushort columns whose sums match exact table row counts.
    # Use C-speed memoryview step-slicing to compute sums.
    td_bytes = bytes(raw_view[td_off:td_off + td_stride * td_count])
    mv16 = memoryview(td_bytes).cast("H")
    num_u16 = td_stride // 2
    u16_cols = {rel: mv16[rel // 2::num_u16] for rel in range(0, td_stride, 2)}
    sum_by_u16 = {}
    mc_rel_candidates = []
    fc_rel_candidates = []
    for rel in range(0, td_stride, 2):
        s = sum(u16_cols[rel])
        sum_by_u16[rel] = s
        if s == mt.m_count:
            mc_rel_candidates.append(rel)
        if s == mt.f_count:
            fc_rel_candidates.append(rel)

    # Disambiguate methodCount & fieldCount by verifying against MethodDef.declaringType on sample types
    m_off, m_stride = mt.m_tbl["off"], mt.m_tbl["stride"]
    mc_rel = None
    for rc in mc_rel_candidates:
        ok_cnt = 0
        tested = 0
        # methodStart candidates: int32 column that pairs with this count to point into MethodDef
        for rs in range(0, td_stride, 4):
            ok_cnt, tested = 0, 0
            for ti in range(0, td_count, 97):
                b = td_off + ti * td_stride
                s = struct.unpack_from("<i", raw_view, b + rs)[0]
                c = struct.unpack_from("<H", raw_view, b + rc)[0]
                if c == 0 or c > 1000 or s < 0 or s + c > mt.m_count:
                    continue
                tested += 1
                dt0 = struct.unpack_from("<i", raw_view, m_off + s * m_stride + 4)[0]
                if dt0 == ti:
                    ok_cnt += 1
            if tested >= 50 and ok_cnt == tested:
                mc_rel = rc
                break
        if mc_rel is not None:
            break

    if mc_rel is None:
        raise ValueError(f"无法从候选列 {mc_rel_candidates} 中确认 method_count 列（自检未通过）")
    # field_count is the remaining ushort column whose sum == f_count (prefer adjacent to method_count within +4/+8 bytes)
    fc_rel = None
    for rc in fc_rel_candidates:
        if rc != mc_rel and abs(rc - mc_rel) <= 8:
            fc_rel = rc
            break
    if fc_rel is None and fc_rel_candidates:
        fc_rel = fc_rel_candidates[0]
    if fc_rel is None:
        raise ValueError(f"无法确认 field_count 列（候选 {fc_rel_candidates}，期望总和 {mt.f_count}）")

    log(f"  [自检] 定位到 custom TypeDef 内 method_count @ +{mc_rel}（总和 {mt.m_count} 精确匹配）、field_count @ +{fc_rel}（总和 {mt.f_count} 精确匹配）")

    # Build stock 88-byte TypeDef explicitly per field so ordering is guaranteed correct.
    # Stock v29 layout offsets:
    #   +0 nameIndex, +4 namespaceIndex, +8 byvalTypeIndex, +12 declaringTypeIndex, +16 parentIndex,
    #   +20 elementTypeIndex, +24 genericContainerIndex, +28 flags,
    #   +32 fieldStart, +36 methodStart, +40 eventStart, +44 propertyStart,
    #   +48 nestedTypesStart, +52 interfacesStart, +56 vtableStart, +60 interfaceOffsetsStart,
    #   +64 method_count(u16), +66 property_count(u16), +68 field_count(u16), +70 event_count(u16),
    #   +72 nested_type_count(u16), +74 vtable_count(u16), +76 interfaces_count(u16), +78 interface_offsets_count(u16),
    #   +80 bitfield(u32), +84 token(u32).
    # For zmd custom layout, the extra 4-byte field sits at +64 right before the 8 counts (so starts are at +32..+60 and counts at +68..+83).
    # Verify name/namespace/start offsets match stock positions before using direct block copy:
    if td_stride != 92:
        raise ValueError(f"非标准 custom TypeDef 步长 {td_stride}（预期 92），暂未适配其他插入位置，请人工核对")

    new_td = bytearray(td_count * 88)
    for i in range(td_count):
        s_off = td_off + i * 92
        d_off = i * 88
        new_td[d_off:d_off + 64] = raw_view[s_off:s_off + 64]
        # Counts block in custom is 16 bytes starting at mc_rel's block start (mc_rel - 0? method_count is first count at +68 when mc_rel==68)
        counts_start = mc_rel  # method_count is first of the 8 ushort counts in IL2CPP
        if counts_start + 16 + 8 > 92:
            raise ValueError(f"counts 起始偏移异常: {counts_start}")
        new_td[d_off + 64:d_off + 80] = raw_view[s_off + counts_start:s_off + counts_start + 16]
        # bitfield & token: token is at +88 (tok_rel), bitfield right before it at +84
        tok_src = s_off + mt.td["tok_rel"]
        new_td[d_off + 80:d_off + 84] = raw_view[tok_src - 4:tok_src]      # bitfield
        new_td[d_off + 84:d_off + 88] = raw_view[tok_src:tok_src + 4]      # token

        # Explicitly enforce method_count and field_count from their verified custom offsets:
        struct.pack_into("<H", new_td, d_off + 64, struct.unpack_from("<H", raw_view, s_off + mc_rel)[0])
        struct.pack_into("<H", new_td, d_off + 68, struct.unpack_from("<H", raw_view, s_off + fc_rel)[0])

    # Verify new TypeDef table by re-reading stock positions:
    sum_mc_new = 0
    sum_fc_new = 0
    for i in range(td_count):
        d = i * 88
        if (struct.unpack_from("<I", new_td, d + 84)[0] >> 24) != 0x02:
            raise ValueError(f"重排后第 {i} 个 TypeDef token 非法")
        sum_mc_new += struct.unpack_from("<H", new_td, d + 64)[0]
        sum_fc_new += struct.unpack_from("<H", new_td, d + 68)[0]
    assert sum_mc_new == mt.m_count and sum_fc_new == mt.f_count, "重排后计数求和校验失败"
    log(f"  [自检通过] 新 88B TypeDef：token@+84、method_count@+64（Σ={sum_mc_new}）、field_count@+68（Σ={sum_fc_new}）全部合规")

    # Write stock header (31 pairs) + pad to original header_size (272) so body offsets stay valid
    hdr = bytearray(mt.header_size)
    struct.pack_into("<II", hdr, 0, 0xFAB11BAF, 29)
    out_pairs = []
    for i in range(31):
        out_pairs.append(mt.pairs[i])
    # Replace typeDefinitions pair with new table appended at EOF
    td_pair_idx = mt.td["pair"]
    if td_pair_idx >= 31:
        raise ValueError(f"typeDefinitions 表头对索引 {td_pair_idx} >= 31（在末尾扩展区），需额外映射处理")
    out_pairs[td_pair_idx] = None  # fill after computing offset

    # Body bytes from original header_size..EOF kept verbatim; extend to 4-byte alignment
    body = bytearray(raw_view[mt.header_size:mt.msize])
    while (mt.header_size + len(body)) % 4 != 0:
        body.append(0)
    new_td_off = mt.header_size + len(body)
    out_pairs[td_pair_idx] = (new_td_off, len(new_td))

    for i, (off, sz) in enumerate(out_pairs):
        struct.pack_into("<II", hdr, 8 + i * 8, off, sz)

    with open(dst_path, "wb") as f:
        f.write(hdr)
        f.write(body)
        f.write(new_td)
    return {
        "input_typeDef_stride": td_stride,
        "output_typeDef_stride": 88,
        "input_header_pairs": mt.header_pair_count,
        "output_header_pairs": 31,
        "typeDef_count": td_count,
        "methodDef_count": mt.m_count,
        "fieldDef_count": mt.f_count,
    }


# ---------------- PE helpers for auto-locating CR / MR ----------------

class PEBinary:
    def __init__(self, path):
        self.path = path
        self.f = open(path, "rb")
        self.mm = mmap.mmap(self.f.fileno(), 0, access=mmap.ACCESS_READ)
        mm = self.mm
        peoff = struct.unpack_from("<I", mm, 0x3C)[0]
        nsec = struct.unpack_from("<H", mm, peoff + 6)[0]
        optsz = struct.unpack_from("<H", mm, peoff + 20)[0]
        opt = peoff + 24
        magic = struct.unpack_from("<H", mm, opt)[0]
        if magic != 0x20B:
            raise ValueError("需要 64 位 PE32+ 二进制")
        self.imgbase = struct.unpack_from("<Q", mm, opt + 24)[0]
        secbase = opt + optsz
        self.secs = []
        for i in range(nsec):
            s = secbase + i * 40
            nm = mm[s:s + 8].rstrip(b"\x00").decode("ascii", "ignore")
            vs, va, rs, ro = struct.unpack_from("<IIII", mm, s + 8)
            self.secs.append((nm, va, vs, rs, ro))

    def va_to_off(self, va):
        rva = va - self.imgbase
        for nm, va0, vs, rs, ro in self.secs:
            if va0 <= rva < va0 + max(vs, rs):
                return ro + (rva - va0)
        return None

    def is_va(self, v):
        return va_in_sections(v, self)

    def close(self):
        self.mm.close()
        self.f.close()


def va_in_sections(v, pe):
    rva = v - pe.imgbase
    for nm, va0, vs, rs, ro in pe.secs:
        if 0 <= rva and va0 <= rva < va0 + max(vs, rs):
            return True
    return False


def find_registrations_in_pe(dll_path, td_count, method_def_count):
    """Auto-find MetadataRegistration and CodeRegistration VAs from binary structures (no hardcoded VAs)."""
    pe = PEBinary(dll_path)
    mm = pe.mm
    rdata = next((s for s in pe.secs if s[0] == ".rdata"), None)
    if not rdata:
        raise ValueError("PE 中找不到 .rdata 节")
    _, rva, vs, rs, ro = rdata
    mv = memoryview(mm[ro:ro + rs]).cast("Q")
    rdata_va_start = pe.imgbase + rva

    # 1. MetadataRegistration: pairs fieldOffsetsCount == td_count and typeDefinitionsSizesCount == td_count adjacent
    # layout (count, ptr) * 8: genericClasses(0), genericInsts(1), genericMethodTable(2), types(3), methodSpecs(4), fieldOffsets(5), typeDefinitionsSizes(6)
    mr_va = None
    qwords = list(mv)  # list of ints ~ 5M entries -> fast in Python (~1s)
    for i in range(len(qwords) - 4):
        if qwords[i] == td_count and qwords[i + 2] == td_count:
            ptr1 = qwords[i + 1]
            ptr2 = qwords[i + 3]
            if not (pe.is_va(ptr1) and pe.is_va(ptr2)):
                continue
            # fieldOffsets is index 5 -> element index of pair start is i/2 - 5
            base_elem = i - 10  # 5 pairs * 2 qwords
            if base_elem < 0:
                continue
            tc, tp = qwords[base_elem + 6], qwords[base_elem + 7]  # types pair = index 3 -> elem base+6/+7
            if not (10000 < tc < 5_000_000 and pe.is_va(tp)):
                continue
            toff = pe.va_to_off(tp)
            if toff is None:
                continue
            good = 0
            for k in range(20):
                pt = struct.unpack_from("<Q", mm, toff + k * 8)[0]
                pto = pe.va_to_off(pt)
                if pto is not None and 1 <= mm[pto + 10] <= 0x1E:
                    good += 1
            if good >= 19:
                mr_va = rdata_va_start + base_elem * 8
                break
    del qwords
    if mr_va is None:
        pe.close()
        raise ValueError("未能通过指纹自动定位 MetadataRegistration（TypeDef 数量指纹未匹配）")
    log(f"  [定位] MetadataRegistration VA = 0x{mr_va:X}（RVA 0x{mr_va - pe.imgbase:X}，typesCount 已抽样验证）")

    # 2. CodeRegistration: find (codeGenModulesCount, codeGenModulesPtr) pair in .rdata whose
    #    array of CodeGenModule* structs each has valid moduleName string and sum(methodPointerCount) == method_def_count.
    # Build set of valid module-name VAs in .rdata (ASCII *.dll\0 or "__Generated\0")
    mod_name_vas = set()
    for m in re.compile(rb"[A-Za-z0-9_.\-]+\.dll\x00").finditer(mm, ro, ro + rs):
        mod_name_vas.add(pe.imgbase + rva + (m.start() - ro))
    # Also "__Generated" string
    gidx = mm.find(b"__Generated\x00", ro, ro + rs)
    if gidx >= 0:
        mod_name_vas.add(pe.imgbase + rva + (gidx - ro))

    mv_q = memoryview(mm[ro:ro + rs]).cast("Q")
    cr_va = None
    # Scan pairs (count, ptr): count at even qword index, ptr at next qword (16-byte pair alignment in .rdata)
    for i in range(0, len(mv_q) - 2):
        cnt = mv_q[i]
        ptr = mv_q[i + 1]
        if not (50 <= cnt <= 5000):
            continue
        if not pe.is_va(ptr):
            continue
        aoff = pe.va_to_off(ptr)
        if aoff is None:
            continue
        # Prefilter first 5 module pointers -> moduleName valid & methodPointerCount plausible
        ok_pre = True
        for k in range(min(5, cnt)):
            mp = struct.unpack_from("<Q", mm, aoff + k * 8)[0]
            mo = pe.va_to_off(mp)
            if mo is None:
                ok_pre = False
                break
            mname_p = struct.unpack_from("<Q", mm, mo)[0]
            mpc = struct.unpack_from("<q", mm, mo + 8)[0]
            mpp = struct.unpack_from("<Q", mm, mo + 16)[0]
            if mname_p not in mod_name_vas or not (0 < mpc < 2_000_000 and pe.is_va(mpp)):
                ok_pre = False
                break
        if not ok_pre:
            continue
        # Full check: sum of methodPointerCount over all modules == method_def_count
        total_mp = 0
        valid_all = True
        for k in range(cnt):
            mp = struct.unpack_from("<Q", mm, aoff + k * 8)[0]
            mo = pe.va_to_off(mp)
            if mo is None:
                valid_all = False
                break
            mpc = struct.unpack_from("<q", mm, mo + 8)[0]
            if mpc < 0 or mpc > 2_000_000:
                valid_all = False
                break
            total_mp += mpc
        if valid_all and total_mp == method_def_count:
            cg_pair_va = rdata_va_start + i * 8
            # In v29 CodeRegistration, codeGenModulesCount is at offset +104 from struct start
            cr_va = cg_pair_va - 104
            # Sanity: genericAdjustorThunks at +32 should be a valid VA pointer (v29 non-29.1 layout)
            cro = pe.va_to_off(cr_va)
            adj_ptr = struct.unpack_from("<Q", mm, cro + 32)[0]
            rev_cnt = struct.unpack_from("<Q", mm, cro)[0]
            rev_ptr = struct.unpack_from("<Q", mm, cro + 8)[0]
            if not (pe.is_va(adj_ptr) and pe.is_va(rev_ptr) and 0 < rev_cnt < 1_000_000):
                log(f"  [!] 候选 CodeRegistration 0x{cr_va:X} 头部字段校验未过，继续查找...")
                cr_va = None
                continue
            break
    del mv_q

    if cr_va is None:
        pe.close()
        raise ValueError("未能通过 codeGenModules 方法指针总数指纹自动定位 CodeRegistration")

    log(f"  [定位] CodeRegistration VA = 0x{cr_va:X}（RVA 0x{cr_va - pe.imgbase:X}，methodPointer 总数={method_def_count} 精确吻合）")
    pe.close()
    return cr_va, mr_va


# ---------------- TVM body-branch classifier (for --dumper) ----------------

def classify_tvm_methods(dll_path, script_json_path, out_dir):
    log("\n[4/4] 正在分析 TVM 函数分布并生成纯净方法清单...")
    f = open(dll_path, "rb")
    mm = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
    peoff = struct.unpack_from("<I", mm, 0x3C)[0]
    nsec = struct.unpack_from("<H", mm, peoff + 6)[0]
    optsz = struct.unpack_from("<H", mm, peoff + 20)[0]
    opt = peoff + 24
    secbase = opt + optsz
    secs = []
    for i in range(nsec):
        s = secbase + i * 40
        nm = mm[s:s + 8].rstrip(b"\x00").decode("ascii", "ignore")
        vs, va, rs, ro = struct.unpack_from("<IIII", mm, s + 8)
        secs.append((nm, va, vs, ro, rs))

    def r2o(rva):
        for nm, va, vs, ro, rs in secs:
            if va <= rva < va + max(vs, rs):
                return ro + rva - va
        return rva

    tvm = next((s for s in secs if s[0] == ".tvm0"), None)
    if not tvm:
        log("  该二进制无 .tvm0 节，无需过滤 TVM。")
        mm.close()
        f.close()
        return
    tlo, thi = tvm[1], tvm[1] + tvm[2]
    exc_rva, exc_sz = struct.unpack_from("<II", mm, opt + 112 + 3 * 8)
    eoff = r2o(exc_rva)
    pd = sorted(struct.unpack_from("<III", mm, eoff + i * 12)[:2] for i in range(exc_sz // 12))
    b_list = [b for b, _ in pd]

    tvm_funcs = set()
    pat = re.compile(b"[\xe8\xe9]")
    for nm, va, vs, ro, rs in secs:
        if nm not in (".text", "il2cpp"):
            continue
        raw = mm[ro:ro + rs]
        pos = 0
        while True:
            m = pat.search(raw, pos)
            if not m:
                break
            idx = m.start()
            if idx + 5 <= len(raw):
                rel = struct.unpack_from("<i", raw, idx + 1)[0]
                dst = va + idx + 5 + rel
                if tlo <= dst < thi:
                    bi = bisect_right(b_list, va + idx) - 1
                    if bi >= 0 and pd[bi][0] <= va + idx < pd[bi][1]:
                        tvm_funcs.add(pd[bi][0])
            pos = idx + 1
    mm.close()
    f.close()

    tvm_iv = sorted((b, e) for b, e in pd if b in tvm_funcs)
    tvm_starts = [x[0] for x in tvm_iv]

    import bisect as _b
    def in_tvm(rva):
        bi = _b.bisect_right(tvm_starts, rva) - 1
        for k in range(bi, max(-1, bi - 4), -1):
            if k < 0:
                break
            b, e = tvm_iv[k]
            if b <= rva < e:
                return True
        return False

    js = json.load(open(script_json_path, "r", encoding="utf-8"))
    methods = js.get("ScriptMethod", [])
    plain, tvm_list = [], []
    for m in methods:
        if in_tvm(int(m["Address"])):
            tvm_list.append(m)
        else:
            plain.append(m)

    json.dump({"ScriptMethod": plain}, open(os.path.join(out_dir, "script_plain.json"), "w", encoding="utf-8"), indent=2, ensure_ascii=False)
    with open(os.path.join(out_dir, "tvm_internal_methods.txt"), "w", encoding="utf-8") as fo:
        for m in tvm_list:
            fo.write(f"0x{int(m['Address']):X}\t{m['Name']}\n")
    log(f"  [完成] 方法总数 {len(methods)}，明文方法 {len(plain)}，体内含 TVM 分支 {len(tvm_list)}（已写入 tvm_internal_methods.txt）")


def bisect_right(arr, x):
    import bisect
    return bisect.bisect_right(arr, x)


def main():
    ap = argparse.ArgumentParser(
        description="终末地 (zmd) IL2CPP v29 metadata 一把梭还原工具（只读原文件，绝不动游戏目录）",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    ap.add_argument("--game-dir", default=DEFAULT_GAME_DIR, help=f"游戏根目录（默认：{DEFAULT_GAME_DIR}）")
    ap.add_argument("--metadata", default=None, help="直接指定 global-metadata.dat 路径（优先于 --game-dir）")
    ap.add_argument("--out-dir", default=DEFAULT_OUT_DIR, help=f"输出目录（默认：{DEFAULT_OUT_DIR}，绝不可在游戏目录内）")
    ap.add_argument("--dumper", action="store_true", help="还原后继续自动定位注册表并调用 Il2CppDumper 完成导出和 TVM 过滤")
    ap.add_argument("--game-dll", default=None, help="GameAssembly.dll 路径（默认在 --game-dir 下找，只读）")
    ap.add_argument("--dumper-exe", default=DEFAULT_DUMPER_EXE, help="支持命令行传 CR/MR 的定制 Il2CppDumper.exe 路径")
    args = ap.parse_args()

    t_start = time.time()
    log("============================================================")
    log("  终末地 (zmd) IL2CPP v29 metadata 一把梭还原工具")
    log("============================================================")

    in_meta = os.path.abspath(args.metadata) if args.metadata else os.path.abspath(os.path.join(args.game_dir, META_REL_PATH))
    if not os.path.isfile(in_meta):
        log(f"[错误] 找不到 metadata 文件: {in_meta}")
        sys.exit(1)

    out_dir = os.path.abspath(args.out_dir)
    game_dir_abs = os.path.abspath(args.game_dir)

    # Safety guards: never write into game directory or alongside original metadata
    if is_under_dir(out_dir, game_dir_abs) and os.path.isdir(game_dir_abs):
        log(f"[拒绝执行] 输出目录 {out_dir} 位于游戏目录 {game_dir_abs} 内！为防止触发游戏文件扫描/污染目录，请指定外部目录。")
        sys.exit(2)
    if os.path.normcase(out_dir) == os.path.normcase(os.path.dirname(in_meta)):
        log("[拒绝执行] 输出目录与输入 metadata 所在目录相同，为保护原文件请换一个输出目录。")
        sys.exit(2)

    os.makedirs(out_dir, exist_ok=True)

    log(f"[1/4] 读取并校验输入文件（只读）: {in_meta}")
    in_hash_before = sha256_file(in_meta)
    log(f"  输入 SHA256: {in_hash_before}")

    mt = MetadataTables(in_meta)
    out_meta = os.path.join(out_dir, "global-metadata.restored.dat")
    report = {
        "input_file": in_meta,
        "input_sha256": in_hash_before,
        "original_file_untouched": True,
        "mode": "",
    }

    log("\n[2/4] 执行布局还原...")
    if mt.is_stock_layout:
        log("  输入已经是官方标准 v29 布局（31 对表头 + 88B TypeDef），直接复制副本，不做改动。")
        shutil.copyfile(in_meta, out_meta)
        report["mode"] = "already_stock_copied"
        meta_stats = {
            "typeDef_count": mt.td_count,
            "methodDef_count": mt.m_count,
            "fieldDef_count": mt.f_count,
            "typeDef_stride": mt.td_stride,
            "header_pairs": mt.header_pair_count,
        }
    else:
        meta_stats = convert_custom_to_stock(mt, out_meta)
        report["mode"] = "restored_custom_to_stock"

    mt.close()

    out_hash = sha256_file(out_meta)
    in_hash_after = sha256_file(in_meta)
    if in_hash_before != in_hash_after:
        log("[严重错误] 输入原文件的 SHA256 发生变化！")
        sys.exit(3)
    report["input_sha256_verified_unchanged"] = (in_hash_before == in_hash_after)
    report["output_file"] = out_meta
    report["output_sha256"] = out_hash
    report["metadata_stats"] = meta_stats
    log(f"\n[完成] 标准 metadata 已输出: {out_meta}")
    log(f"  输出大小: {os.path.getsize(out_meta):,} 字节，SHA256: {out_hash}")
    log(f"  原文件未改动校验: {'通过（SHA256 前后一致）' if report['input_sha256_verified_unchanged'] else '失败'}")

    # Save report JSON
    report_path = os.path.join(out_dir, "zmd_metadata_restore_report.json")
    report["elapsed_sec_metadata_only"] = round(time.time() - t_start, 2)

    if args.dumper:
        dll_path = os.path.abspath(args.game_dll) if args.game_dll else os.path.abspath(os.path.join(args.game_dir, GAME_DLL_REL))
        if not os.path.isfile(dll_path):
            log(f"\n[错误] --dumper 模式找不到 GameAssembly.dll: {dll_path}")
            json.dump(report, open(report_path, "w", encoding="utf-8"), indent=2, ensure_ascii=False)
            sys.exit(1)
        dumper_exe = os.path.abspath(args.dumper_exe)
        if not os.path.isfile(dumper_exe):
            log(f"\n[错误] 找不到定制版 Il2CppDumper.exe: {dumper_exe}")
            log(f"  请先运行 {os.path.join(SCRIPT_DIR, 'build_zmd.ps1')} 编译本仓库 Il2CppDumper，或用 --dumper-exe 指定路径。")
            json.dump(report, open(report_path, "w", encoding="utf-8"), indent=2, ensure_ascii=False)
            sys.exit(1)

        log("\n[3/4] 在 GameAssembly.dll 中自动定位 CodeRegistration / MetadataRegistration（只读 PE 文件）...")
        td_cnt = meta_stats.get("typeDef_count") or meta_stats.get("typeDef_count", 0)
        m_cnt = meta_stats.get("methodDef_count")
        if not m_cnt:
            mt_tmp = MetadataTables(in_meta)
            m_cnt = mt_tmp.m_count
            td_cnt = mt_tmp.td_count
            mt_tmp.close()
        cr_va, mr_va = find_registrations_in_pe(dll_path, td_cnt, m_cnt)

        dump_dir = os.path.join(out_dir, "il2cpp_dump")
        os.makedirs(dump_dir, exist_ok=True)
        cmd = [dumper_exe, dll_path, out_meta, dump_dir, hex(cr_va), hex(mr_va)]
        log("  调用: " + " ".join(f'"{c}"' if " " in c else c for c in cmd))
        proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace")
        log(proc.stdout)
        if proc.stderr.strip():
            log("  [stderr] " + proc.stderr.strip()[:1000])

        dump_cs = os.path.join(dump_dir, "dump.cs")
        script_json = os.path.join(dump_dir, "script.json")
        if not os.path.isfile(dump_cs) or not os.path.isfile(script_json):
            log("[错误] Il2CppDumper 未生成预期的 dump.cs / script.json，请查看上方日志。")
            report["dumper_success"] = False
            json.dump(report, open(report_path, "w", encoding="utf-8"), indent=2, ensure_ascii=False)
            sys.exit(4)

        report["dumper_success"] = True
        report["code_registration_va"] = hex(cr_va)
        report["metadata_registration_va"] = hex(mr_va)
        report["dump_output_dir"] = dump_dir

        classify_tvm_methods(dll_path, script_json, dump_dir)

        log("\n================ 一把梭全部完成 ================")
        log(f"  标准 metadata : {out_meta}")
        log(f"  dump.cs       : {dump_cs}")
        log(f"  DummyDll 目录 : {os.path.join(dump_dir, 'DummyDll')}（可直接用 dnSpy/ILSpy 打开）")
        log(f"  script.json   : {script_json}（注意 Address 为 RVA）")
        log(f"  script_plain  : {os.path.join(dump_dir, 'script_plain.json')}（剔除 TVM 方法后的纯净列表）")
        log(f"  TVM 避雷名单  : {os.path.join(dump_dir, 'tvm_internal_methods.txt')}")
    else:
        log(f"\n报告文件: {report_path}")
        log("提示：加上 --dumper 参数可一条命令继续自动定位注册表、跑 Il2CppDumper 并生成 TVM 过滤清单。")

    report["total_elapsed_sec"] = round(time.time() - t_start, 2)
    json.dump(report, open(report_path, "w", encoding="utf-8"), indent=2, ensure_ascii=False)
    log(f"\n总耗时: {report['total_elapsed_sec']:.1f} 秒。原 metadata 文件 SHA256 前后一致（未做任何修改）。")


if __name__ == "__main__":
    main()
