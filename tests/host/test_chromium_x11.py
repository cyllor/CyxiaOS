"""Real production stack bytes and framebuffer controls. No browser verdict."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from tests.host.test_file_execution_lease import rust_item
from tests.host.test_native_dynamic_read_submit import BUSINESS, ROOT, libraries


class ContentShellStartup(unittest.TestCase):
    def test_production_stack_limits_x11_to_the_browser_image(self):
        elf = (ROOT / "crates/posix/src/executable_tests.rs").read_text()
        helpers = "\n".join(rust_item(elf, item) for item in (
            "fn put16(", "fn put32(", "fn put64(", "fn header(", "fn image(",
            "fn interpreter()", "fn dynamic_exec("))
        libs = libraries()
        with tempfile.TemporaryDirectory(prefix="cyx-x11-start-") as directory:
            source = Path(directory) / "launch.rs"
            implementation = BUSINESS / "task_services/dynamic_image.rs"
            source.write_text("#[path=" + json.dumps(str(implementation)) + "] mod launch;\n" + helpers + HARNESS)
            for active in (False, True):
                binary = source.with_suffix("")
                command = [os.environ.get("RUSTC", "rustc"), "--edition=2024", str(source),
                           "--cfg", 'feature="v0303-browser-runtime-trial"', "-o", str(binary)]
                if active:
                    command.extend(["--cfg", 'feature="v0303-browser-image-trial"'])
                for name, path in libs.items():
                    deps = path.parent if path.parent.name == "deps" else path.parent / "deps"
                    command += ["--extern", name + "=" + str(path), "-L", "dependency=" + str(deps)]
                for cmd in (command, [str(binary)]):
                    result = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
                    self.assertEqual(result.returncode, 0, result.stdout + result.stderr)


HARNESS = r"""
use cyxia_posix::{ImageAbi,executable::{Region,paged}};
use sha2::{Digest,Sha256};
const IMAGE_BASE:u64=336<<30;
const PAGE_SIZE:u64=4096;
struct Elf(Vec<u8>);
impl paged::Source for Elf {
    fn identity(&self) -> paged::Identity {
        paged::Identity{digest:Sha256::digest(&self.0).into(),generation:1,bytes:self.0.len()as u64}
    }
    fn read_exact_at(&mut self,offset:u64,out:&mut[u8])->Result<(),paged::ReadError>{
        out.copy_from_slice(&self.0[offset as usize..offset as usize+out.len()]); Ok(())
    }
}
fn main(){
    let region=|address| Region{address,size:16*PAGE_SIZE};
    let bias=IMAGE_BASE+65536;
    let app=paged::parse_dynamic_executable(&mut Elf(dynamic_exec(3)),ImageAbi::Aarch64,
        region(IMAGE_BASE),IMAGE_BASE).unwrap();
    let loader=paged::parse_interpreter(&mut Elf(interpreter()),ImageAbi::Aarch64,region(bias),bias).unwrap();
    let base=384u64<<30;
    for (path, shell) in [("/app/out/CyxiaOSArm64/content_shell",true),("/app/content_shell",true),
                          ("/app/library-probe",false),("/app/content_shell2",false)] {
        let mut stack=[0u8;4096];
        let entry=launch::build_initial_stack(&mut stack,base,&app,&loader,[11;16],0x10000,path.as_bytes()).unwrap();
        assert_eq!(entry.pc,loader.entry());
        assert_eq!(entry.tpidr_el0,0);
        assert_eq!(entry.sp % 16,0);
        let word=|i:usize| {
            let start=(entry.sp-base) as usize+8*i;
            u64::from_le_bytes(stack[start..start+8].try_into().unwrap())
        };
        let text=|i:usize| {
            let bytes=&stack[(word(i)-base) as usize..];
            std::str::from_utf8(&bytes[..bytes.iter().position(|&v|v==0).unwrap()]).unwrap()
        };
        assert_eq!(text(1),path);
        // The stack builder emits the actual pre-mapped helper's ELF base.
        let mut aux=word(0) as usize+2;
        while word(aux)!=0 {aux+=1;}
        aux+=1;
        let mut vdso=None;
        while word(aux)!=0 {if word(aux)==33{vdso=Some(word(aux+1));}aux+=2;}
        assert_eq!(vdso,Some(0x10000));
        let argc=word(0) as usize;
        assert_eq!(word(argc+1),0);
        assert_eq!(text(argc+2),"LD_LIBRARY_PATH=/lib/aarch64-linux-gnu");
        if shell && cfg!(feature="v0303-browser-image-trial") {
            assert_eq!(argc,4);
            assert_eq!(text(2),"--ozone-platform=x11");
            assert_eq!(text(3),"--disable-gpu");
            assert!(text(4).starts_with("data:text/html,"));
            assert!(text(4).contains("isTrusted"));
            assert_eq!(text(argc+3),"DISPLAY=:0");
            assert_eq!(word(argc+4),0);
        } else {
            assert_eq!(argc,1);
            assert_eq!(word(argc+3),0);
        }
    }
}
"""


class X11FrameChecks(unittest.TestCase):
    def test_window_identity_and_visible_rgb_must_advance_together(self):
        import sys
        sys.path.insert(0, str(ROOT / "tools"))
        import chromium_x11_interaction as ui
        surface = {"id": 7, "x": 100, "y": 50, "width": 640, "height": 480,
                   "class": "Content_shell", "instance": "content_shell", "title": "Cyxia input ready"}
        frame = b"P6\n1024 768\n255\n" + bytes([41, 85, 153]) * (1024 * 768)
        self.assertEqual(ui.match_window([surface], 0, None), surface)
        self.assertTrue(ui.painted(frame, surface, 0))
        self.assertFalse(ui.painted(frame, surface, 1))
        self.assertIsNone(ui.match_window([surface], 1, 7))
        self.assertIsNone(ui.match_window([{**surface, "class": "X11_PROBE"}], 0, None))
        with self.assertRaises(ValueError):
            ui.match_window([surface, {**surface, "id": 8}], 0, None)
        with self.assertRaises(ValueError):
            ui.match_window([{**surface, "title": "Cyxia key accepted"}], 2, 22)
        for bad in (frame[:-3], frame + b"extra", frame.replace(b"1024 768", b"768 1024", 1)):
            with self.assertRaises(ValueError):
                ui.painted(bad, surface, 0)
        with self.assertRaises(ValueError):
            ui.painted(frame, {**surface, "x": -1}, 0)

    def test_no_guest_browser_means_no_input_and_no_positive_receipt(self):
        import sys
        from unittest.mock import Mock, patch
        sys.path.insert(0, str(ROOT / "tools"))
        import chromium_x11_interaction as ui
        with tempfile.TemporaryDirectory(prefix="cyx-x11-absent-") as temp:
            output = Path(temp) / "result"
            guest = Mock()
            with patch.object(ui, 'windows', return_value=[]) as observed, \
                    patch.object(ui, 'pump'), \
                    patch.object(ui.time, 'monotonic', side_effect=[0, 0, 0, 31]):
                with self.assertRaisesRegex(TimeoutError, "Cyxia input ready"):
                    ui.check_input(guest, output)
            observed.assert_called_once()
            guest.qmp.execute.assert_not_called()
            self.assertFalse((output / 'interaction.json').exists())
