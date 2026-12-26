#pragma once
#include "setup_flow.h"
#include "../efi.h"

typedef enum { SCAN, RECHECK, COPY_FILES, VERIFY_FILES, BOOT_RECORD, COPY_BROWSER, VERIFY_BROWSER, CHECK_BROWSER } Phase;
bool setup_init(System *table);
Action setup_page(Page page);
void setup_progress(Phase phase, unsigned percent);
void reset_vm(bool shutdown);
