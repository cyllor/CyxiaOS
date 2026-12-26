// A bounded, declarative setup script. Parse the whole file before any I/O
// to the target. Scripts name packages only, never disks, offsets or commands
// to execute on the host. Verification is part of each install operation.
#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef enum { INSTALL_OS, INSTALL_CHROMIUM } Package;
typedef struct { Package steps[2]; } Script;

static inline bool command_is(const uint8_t *line, size_t size, const char *cmd) {
    for (size_t i=0; i<size; i++)
        if (!cmd[i] || line[i]!=(uint8_t)cmd[i]) return false;
    return !cmd[size];
}

static inline bool parse_script(const uint8_t *data, size_t size, Script *plan) {
    if (!size || size>2048) return false;
    size_t count=0;
    bool checked=false;
    for (size_t pos=0; pos<size;) {
        size_t start=pos;
        while (pos<size && data[pos]!='\n') {
            if (data[pos]!='\r' && (data[pos]<32 || data[pos]>126)) return false;
            pos++;
        }
        size_t n=pos-start;
        const uint8_t *line=data+start;
        if (pos<size) pos++;
        if (n && line[n-1]=='\r') n--;
        if (!n || line[0]=='#') continue;
        if (!checked) {
            if (!command_is(line,n,"check chromium")) return false;
            checked=true;
            continue;
        }
        if (count>=2) return false;
        if (command_is(line,n,"install cyxiaos")) plan->steps[count++]=INSTALL_OS;
        else if (command_is(line,n,"install chromium")) plan->steps[count++]=INSTALL_CHROMIUM;
        else return false;
    }
    return count==2 && plan->steps[0]!=plan->steps[1];
}
