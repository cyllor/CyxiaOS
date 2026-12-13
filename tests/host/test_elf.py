import struct
import unittest
from tools.check_elf import inspect_elf, inspect_linked_kernel, boot_profile, symbol

def fixture(flags=5,pa=0x40200000,mem=4096):
 b=bytearray(512)
 struct.pack_into('<16sHHIQQQIHHHHHH',b,0,b'\x7fELF\x02\x01\x01'+b'\0'*9,2,183,1,0x40200000,64,0,0,64,56,1,64,0,0)
 struct.pack_into('<IIQQQQQQ',b,64,1,flags,256,pa,pa,16,mem,1)
 return bytes(b)
class ElfTests(unittest.TestCase):
 def test_valid(self):self.assertEqual(inspect_elf(fixture())['entry'],0x40200000)
 def test_entry_instruction_requires_four_file_backed_bytes(self):
  for size in (0,1,2,3,4,5,16):
   with self.subTest(size=size):
    b=bytearray(fixture());struct.pack_into('<Q',b,64+32,size)
    if size<4:
     with self.assertRaises(ValueError):inspect_elf(b)
    else:
     self.assertEqual(inspect_elf(b)['entry'],0x40200000)
 def test_reference_entry_requires_correct_physical_mapping(self):
  for shift in (4,4096,8192):
   with self.subTest(shift=shift):
    b=bytearray(fixture());struct.pack_into('<Q',b,64+24,0x40200000+shift)
    with self.assertRaises(ValueError):inspect_elf(b)
  # Non-entry segments may still have distinct physical/virtual mappings.
  b=bytearray(fixture());struct.pack_into('<H',b,56,2)
  struct.pack_into('<IIQQQQQQ',b,120,1,4,288,0x40202000,0x40201000,16,4096,1)
  self.assertEqual(len(inspect_elf(b)['loads']),2)
 def test_truncated(self):
  with self.assertRaises(ValueError):inspect_elf(fixture()[:80])
 def test_wx(self):
  with self.assertRaises(ValueError):inspect_elf(fixture(flags=7))
 def test_page_granule_wx_conflict(self):
  # Disjoint PT_LOAD byte intervals can still share a 4 KiB mapping page.
  # The AArch64 boot checker must reject either a physical or virtual alias.
  for pa,va in ((0x40200800,0x40201800),(0x40201800,0x40200800),
                (0x40200800,0x40200800)):
   for reverse in (False,True):
    with self.subTest(pa=pa,va=va,reverse=reverse):
     b=bytearray(fixture(mem=0x800));struct.pack_into('<H',b,56,2)
     struct.pack_into('<IIQQQQQQ',b,120,1,6,288,va,pa,16,0x800,1)
     if reverse:
      first,second=bytes(b[64:120]),bytes(b[120:176])
      b[64:176]=second+first
     with self.assertRaisesRegex(ValueError,r'page-level W\^X'):
      inspect_elf(b)
 def test_page_granule_compatible_and_adjacent(self):
  for pa,va,flags in ((0x40200800,0x40200800,4),(0x40201000,0x40201000,6)):
   b=bytearray(fixture(mem=0x800));struct.pack_into('<H',b,56,2)
   struct.pack_into('<IIQQQQQQ',b,120,1,flags,288,va,pa,16,0x800,1)
   self.assertEqual(len(inspect_elf(b)['loads']),2)
 def test_dtb_cover(self):
  with self.assertRaises(ValueError):inspect_elf(fixture(pa=0x40000000))
 def test_segment_overflow(self):
  with self.assertRaises(ValueError):inspect_elf(fixture(mem=2**64-1))
 def test_nonempty_file_with_zero_memory_is_rejected(self):
  b=bytearray(fixture());struct.pack_into('<H',b,56,2)
  struct.pack_into('<IIQQQQQQ',b,120,1,7,256,0x40000000,0x40000000,16,0,1)
  with self.assertRaises(ValueError):inspect_elf(b)

class LinkedKernelTests(unittest.TestCase):
 def test_linked_pie_is_explicit_and_never_broadens_boot_input(self):
  for kind in (2, 3):
   b=bytearray(fixture());struct.pack_into('<H',b,16,kind)
   self.assertEqual(inspect_linked_kernel(b)['linked_elf_kind'],kind)
   if kind==3:
    for inspect in (inspect_elf,boot_profile):
     with self.assertRaisesRegex(ValueError,'not AArch64 executable'):inspect(b)
  b=bytearray(fixture());struct.pack_into('<H',b,16,1)
  with self.assertRaisesRegex(ValueError,'not AArch64 executable'):inspect_linked_kernel(b)

 def test_linked_kernel_refuses_an_interpreter(self):
  for kind in (2,3):
   b=bytearray(fixture());struct.pack_into('<H',b,16,kind)
   struct.pack_into('<H',b,56,2)
   struct.pack_into('<IIQQQQQQ',b,120,3,4,288,0,0,8,8,1)
   with self.assertRaisesRegex(ValueError,'must not request an interpreter'):inspect_linked_kernel(b)

 def test_linked_pie_keeps_entry_pool_overflow_and_wx_constraints(self):
  cases=[(24,'<Q',0x40200004),(64+24,'<Q',0x50000000),
         (64+4,'<I',7),(64+32,'<Q',3),(64+40,'<Q',2**64-1)]
  for offset,fmt,value in cases:
   b=bytearray(fixture());struct.pack_into('<H',b,16,3)
   struct.pack_into(fmt,b,offset,value)
   with self.subTest(offset=offset),self.assertRaises(ValueError):inspect_linked_kernel(b)

class BootProfileTests(unittest.TestCase):
 def image(self, version=1, ram=512, heap=4096, size=24, backed=True):
  b=bytearray(fixture())+bytearray(512)
  struct.pack_into('<Q', b, 40, 512)
  struct.pack_into('<H', b, 60, 3)
  struct.pack_into('<Q', b, 64+32, 32 if backed else 16)
  struct.pack_into('<QQQ', b, 264, version, ram, heap)
  struct.pack_into('<IIQQQQIIQQ', b, 576, 0, 2, 0, 0, 800, 24, 2, 0, 8, 24)
  name=b'\0CYXIA_BOOT_PROFILE\0'
  struct.pack_into('<IIQQQQIIQQ', b, 640, 0, 3, 0, 0, 900, len(name), 0, 0, 1, 0)
  struct.pack_into('<IBBHQQ', b, 800, 1, 0x11, 0, 1, 0x40200008, size)
  b[900:900+len(name)]=name
  return b
 def test_legacy_and_explicit_profiles(self):
  self.assertEqual(boot_profile(fixture()), dict(version=0, ram_mib=256, heap_pages=2048))
  self.assertEqual(boot_profile(self.image()), dict(version=1, ram_mib=512, heap_pages=4096))
  self.assertEqual(boot_profile(self.image(ram=256,heap=2048))['ram_mib'],256)
 def test_native_prototype_profile(self):
  self.assertEqual(boot_profile(self.image(ram=1024,heap=2048)),
                   dict(version=1,ram_mib=1024,heap_pages=2048))
 def test_wayland_desktop_profile_and_mismatched_pairs(self):
  self.assertEqual(boot_profile(self.image(ram=1024,heap=12288)),
                   dict(version=1,ram_mib=1024,heap_pages=12288))
  for ram,heap in ((256,12288),(512,12288),(1024,12287),(1024,12289)):
   with self.subTest(ram=ram,heap=heap), self.assertRaisesRegex(ValueError,"unsupported boot profile"):
    boot_profile(self.image(ram=ram,heap=heap))
 def test_unsupported_or_unbacked_profile_rejected(self):
  for options in ({'version':2}, {'ram':256}, {'heap':2048}, {'size':16}, {'backed':False}):
   with self.subTest(options=options), self.assertRaises(ValueError):
    boot_profile(self.image(**options))
 def test_malformed_symbol_tables_fail_with_value_error(self):
  changes=[(576+40,'<I',3), (576+56,'<Q',16), (576+32,'<Q',25),
           (576+24,'<Q',1020), (800,'<I',1000), (640+4,'<I',1)]
  for offset,encoding,value in changes:
   b=self.image();struct.pack_into(encoding,b,offset,value)
   with self.subTest(offset=offset,value=value),self.assertRaises(ValueError):
    symbol(b,'CYXIA_BOOT_PROFILE')
  for length in range(64):
   with self.assertRaises(ValueError):symbol(bytes(length),'CYXIA_BOOT_PROFILE')

 def boundary_image(self):
  b=self.image(size=0)
  struct.pack_into('<H',b,56,2)
  struct.pack_into('<IIQQQQQQ',b,120,1,6,304,0x40201000,0x40201000,16,4096,1)
  struct.pack_into('<Q',b,800+8,0x40201000)
  b[900:919]=b'\0__stack_top\0'+bytes(6)
  return b

 def test_zero_size_linker_symbol_at_contiguous_load_boundary_resolves_once(self):
  self.assertEqual(symbol(self.boundary_image(),'__stack_top'),
                   dict(va=0x40201000,pa=0x40201000,size=0))

 def test_boundary_symbol_with_distinct_physical_mappings_is_ambiguous(self):
  b=self.boundary_image();struct.pack_into('<Q',b,120+24,0x40202000)
  with self.assertRaisesRegex(ValueError,'ambiguous symbol'):symbol(b,'__stack_top')

 def test_duplicate_symbol_table_entries_are_not_collapsed(self):
  for second_value in (0x40201000,0x40201008):
   b=self.boundary_image();struct.pack_into('<Q',b,576+32,48)
   b[824:848]=b[800:824];struct.pack_into('<Q',b,824+8,second_value)
   with self.subTest(second_value=second_value),self.assertRaisesRegex(ValueError,'ambiguous symbol'):
    symbol(b,'__stack_top')

 def test_defined_unmapped_boot_profile_is_not_legacy_absence(self):
  for value,size in ((0x50000000,24),(0x40200ff8,24),(2**64-8,24)):
   b=self.image();struct.pack_into('<QQ',b,808,value,size)
   with self.subTest(value=value,size=size),self.assertRaisesRegex(ValueError,'unmapped symbol'):
    boot_profile(b)

 def test_unmapped_duplicate_definition_is_not_ignored(self):
  for reverse in (False,True):
   for value,length in ((0x50000000,0),(0x40201ff8,16),(2**64-8,16)):
    b=self.boundary_image();struct.pack_into('<Q',b,576+32,48)
    b[824:848]=b[800:824];struct.pack_into('<QQ',b,832,value,length)
    if reverse:b[800:848]=b[824:848]+b[800:824]
    with self.subTest(reverse=reverse,value=value,length=length),self.assertRaisesRegex(ValueError,'unmapped symbol'):
     symbol(b,'__stack_top')

 def test_undefined_symbol_is_not_a_definition(self):
  b=self.image();struct.pack_into('<Q',b,576+32,48)
  b[824:848]=b[800:824];struct.pack_into('<HQQ',b,830,0,0,0)
  self.assertEqual(boot_profile(b),dict(version=1,ram_mib=512,heap_pages=4096))
  struct.pack_into('<HQQ',b,806,0,0,0)
  self.assertEqual(boot_profile(b),dict(version=0,ram_mib=256,heap_pages=2048))
