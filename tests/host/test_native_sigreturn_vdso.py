"""Validate the exact emitted vDSO ELF with a consumer-side dynamic lookup.

The producer is the compiled POSIX IMAGE constant; readelf independently reads
its headers, dynamic symbols and version definition. This is image evidence,
not a claim that a libc unwinder has run in an AArch64 guest.
"""
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile
import unittest

from tests.host.test_native_wait_signal_mask import library


class NativeSigreturnVdsoTests(unittest.TestCase):
    def test_emitted_elf_exports_only_the_versioned_sigreturn_in_an_rx_load(self):
        libraries=library()
        dependencies=libraries.parent if libraries.parent.name=="deps" else libraries.parent/"deps"
        with tempfile.TemporaryDirectory(prefix="cyx-sigreturn-elf-") as temporary:
            directory=Path(os.environ.get("CYXIA_VDSO_EVIDENCE",temporary))
            directory.mkdir(parents=True,exist_ok=True)
            source,binary,elf=directory/"image.rs",directory/"image",directory/"vdso.elf"
            source.write_text('fn main(){std::fs::write(std::env::args_os().nth(1).unwrap(),cyxia_posix::signal::vdso_image::IMAGE).unwrap();}\n')
            compile_command=[os.environ.get("RUSTC","rustc"),"--edition=2024",str(source),"--extern","cyxia_posix="+str(libraries),
                "-L","dependency="+str(dependencies),"-o",str(binary)]
            subprocess.run(compile_command,check=True,capture_output=True,text=True,timeout=60)
            subprocess.run([str(binary),str(elf)],check=True,timeout=30)
            result=subprocess.run(["readelf","--wide","--file-header","--program-headers","--dynamic","--dyn-syms","--version-info",str(elf)],
                capture_output=True,text=True,timeout=30)
            (directory/"readelf.log").write_text(result.stdout+result.stderr)
            self.assertEqual(result.returncode,0,result.stderr)
            self.assertEqual(result.stderr,"")
            self.assertIn("__kernel_rt_sigreturn@@LINUX_2.6.39",result.stdout)
            self.assertIn("Library soname: [linux-vdso.so.1]",result.stdout)
            page=elf.read_bytes();self.assertEqual(len(page),4096)
            self.assertEqual(page[:7],b"\x7fELF\x02\x01\x01")
            self.assertEqual(struct.unpack_from("<HHI",page,16),(3,183,1))
            phoff=struct.unpack_from("<Q",page,32)[0]
            phentsize,phnum=struct.unpack_from("<HH",page,54)
            headers=[struct.unpack_from("<IIQQQQQQ",page,phoff+i*phentsize) for i in range(phnum)]
            loads=[p for p in headers if p[0]==1];dynamic=[p for p in headers if p[0]==2]
            self.assertEqual(len(loads),1);self.assertEqual(loads[0][1:],(5,0,0,0,4096,4096,4096))
            self.assertEqual(len(dynamic),1);self.assertEqual(dynamic[0][1],4)
            tags={}
            for at in range(dynamic[0][2],dynamic[0][2]+dynamic[0][5],16):
                key,value=struct.unpack_from("<QQ",page,at)
                if key==0:break
                self.assertNotIn(key,tags);tags[key]=value
            self.assertTrue({5,6,10,11,4,0x6ffffff0,0x6ffffffc,0x6ffffffd}.issubset(tags))
            self.assertFalse({7,17,23}.intersection(tags),"vDSO has no loader relocations")
            strings=page[tags[5]:tags[5]+tags[10]]
            name=lambda offset:strings[offset:strings.index(0,offset)].decode()
            # Consumer-side SysV hash lookup, using ELF dynamic pointers rather
            # than producer offsets, finds the sole exported implementation.
            bucket_count,chain_count=struct.unpack_from("<II",page,tags[4])
            self.assertEqual((bucket_count,chain_count),(1,2))
            index=struct.unpack_from("<I",page,tags[4]+8)[0]
            symbol=struct.unpack_from("<IBBHQQ",page,tags[6]+index*tags[11])
            self.assertEqual((name(symbol[0]),symbol[1],symbol[2],symbol[5]),("__kernel_rt_sigreturn",0x12,0,8))
            self.assertEqual(page[symbol[4]:symbol[4]+8],struct.pack("<II",0xd2801168,0xd4000001))
            version=struct.unpack_from("<H",page,tags[0x6ffffff0]+index*2)[0]
            verdef=struct.unpack_from("<HHHHIII",page,tags[0x6ffffffc])
            self.assertEqual((verdef[0],verdef[2],verdef[3],tags[0x6ffffffd]),(1,version,1,1))
            version_name=struct.unpack_from("<I",page,tags[0x6ffffffc]+verdef[5])[0]
            self.assertEqual(name(version_name),"LINUX_2.6.39")
            self.assertEqual(struct.unpack_from("<I",page,tags[4]+8+4*bucket_count+4*index)[0],0)
            (directory/"image-contract.json").write_text(json.dumps({"guest_execution":False,"bytes":len(page),
                "machine":"AARCH64","type":"ET_DYN","load_permissions":"RX","relocations":False,
                "symbol":name(symbol[0]),"version":name(version_name),"symbol_offset":symbol[4],
                "instruction_words":["0xd2801168","0xd4000001"],"compile_command":compile_command},indent=2)+"\n")


if __name__=="__main__":
    unittest.main()
