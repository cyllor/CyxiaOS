#include <stddef.h>
#include <stdint.h>
void* memcpy(void* destination, const void* source, size_t count) {
  unsigned char* out = (unsigned char*)destination;
  const unsigned char* in = (const unsigned char*)source;
  for (size_t i=0;i<count;++i) out[i]=in[i];
  return destination;
}
void* memset(void* destination, int byte, size_t count) {
  unsigned char* out=(unsigned char*)destination;
  for(size_t i=0;i<count;++i) out[i]=(unsigned char)byte;
  return destination;
}
void* memmove(void* destination, const void* source, size_t count) {
  unsigned char* out=(unsigned char*)destination;
  const unsigned char* in=(const unsigned char*)source;
  if((uintptr_t)out<(uintptr_t)in) for(size_t i=0;i<count;++i) out[i]=in[i];
  else for(size_t i=count;i!=0;--i) out[i-1]=in[i-1];
  return destination;
}
int memcmp(const void* first,const void* second,size_t count) {
  const unsigned char* a=(const unsigned char*)first;
  const unsigned char* b=(const unsigned char*)second;
  for(size_t i=0;i<count;++i) if(a[i]!=b[i]) return a[i]<b[i]?-1:1;
  return 0;
}
void* memchr(const void* bytes,int value,size_t count) {
  const unsigned char* input=(const unsigned char*)bytes;
  for(size_t i=0;i<count;++i) if(input[i]==(unsigned char)value)return (void*)(input+i);
  return NULL;
}
