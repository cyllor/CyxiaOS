#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "install_script.h"

static bool valid(const char *s) {
    Script plan;
    return parse_script((const uint8_t *)s, strlen(s), &plan);
}
int main(void) {
    FILE *file=fopen("install.cyx","rb");
    assert(file);
    uint8_t source[2049];
    size_t n=fread(source,1,sizeof source,file);
    fclose(file);
    Script plan;
    assert(parse_script(source,n,&plan));
    assert(plan.steps[0]==INSTALL_OS && plan.steps[1]==INSTALL_CHROMIUM);
    assert(valid("# test\r\ncheck chromium\r\ninstall chromium\r\ninstall cyxiaos"));
    assert(!valid("install cyxiaos\ninstall chromium\n"));
    assert(!valid("check chromium\ninstall cyxiaos\n"));
    assert(!valid("check chromium\ninstall chromium\ninstall chromium\n"));
    assert(!valid("check chromium\ninstall cyxiaos\ninstall chromium\nreboot\n"));
    assert(!valid("check chromium\ninstall cyxiaos\ninstall chromium /dev/sda\n"));
    source[n++]=0;
    assert(!parse_script(source,n,&plan));
    assert(!parse_script(source,sizeof source,&plan));
    assert(!parse_script(source,0,&plan));
}
