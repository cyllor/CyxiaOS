import ctypes as C,struct,sys
from pathlib import Path
lib=C.CDLL('/usr/lib/x86_64-linux-gnu/libLLVM.so.19.1')
for n in ['LLVMInitializeAArch64TargetInfo','LLVMInitializeAArch64Target','LLVMInitializeAArch64TargetMC','LLVMInitializeAArch64Disassembler']:getattr(lib,n)()
lib.LLVMCreateDisasm.restype=C.c_void_p;lib.LLVMCreateDisasm.argtypes=[C.c_char_p,C.c_void_p,C.c_int,C.c_void_p,C.c_void_p]
ctx=lib.LLVMCreateDisasm(b'aarch64-unknown-none',None,0,None,None);assert ctx
lib.LLVMDisasmInstruction.restype=C.c_size_t
lib.LLVMDisasmInstruction.argtypes=[C.c_void_p,C.c_void_p,C.c_uint64,C.c_uint64,C.c_char_p,C.c_size_t]
elf=Path(sys.argv[1]).read_bytes();start,end=[int(a,0) for a in sys.argv[2:4]]
phoff=struct.unpack_from('<Q',elf,32)[0];phsize,phnum=struct.unpack_from('<HH',elf,54)
load=[struct.unpack_from('<IIQQQQQQ',elf,phoff+i*phsize) for i in range(phnum)]
seg=next(s for s in load if s[0]==1 and s[3]<=start<end<=s[3]+s[5])
code=elf[seg[2]+start-seg[3]:seg[2]+end-seg[3]];buf=C.create_string_buffer(code)
for i in range(0,len(code),4):
 out=C.create_string_buffer(256);size=lib.LLVMDisasmInstruction(ctx,C.byref(buf,i),len(code)-i,start+i,out,len(out));assert size==4,(hex(start+i),size)
 ins=out.value.decode();hint=''
 if ins.strip().split()[0] in ['bl','b','b.eq','b.ne','b.lo','b.hs','b.hi','b.ls','b.ge','b.gt','b.lt','b.le','b.pl','b.mi','cbz','cbnz','tbz','tbnz'] and '#' in ins:
  off=int(ins.rsplit('#',1)[-1]);hint=f' ; target={start+i+off:#x}'
 print(f'{start+i:016x}: {code[i:i+4].hex()} {ins}{hint}')
