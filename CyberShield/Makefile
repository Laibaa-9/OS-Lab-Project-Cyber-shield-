# ===========================================================================
#  CyberShield - USB Device Security Monitor
#
#  make                  build the monitor (and the dashboard if GTK3 is present)
#  make monitor          build build/cybershield only
#  make gui              build build/cybershield-gui (requires libgtk-3-dev)
#  make <module>         compile one module: core detection security scanning logging
#  make test-<module>    run one module test: core detection security scanning logging
#  make test             run every test, including the integration test
#  make clean            remove build artefacts
# ===========================================================================
CC      ?= gcc
CFLAGS  ?= -O2 -g
LDFLAGS ?=

# Mandatory flags are kept separate so that "make CFLAGS=..." cannot remove them.
CS_CFLAGS  := -std=c11 -Wall -Wextra -D_GNU_SOURCE -Isrc -pthread
CS_LDFLAGS := -pthread

BUILD   := build
OBJDIR  := $(BUILD)/obj
TBIN    := $(BUILD)/tests
TARGET  := $(BUILD)/cybershield
GUI     := $(BUILD)/cybershield-gui

CORE_SRC      := src/core/main.c src/core/daemon.c src/core/auth.c
DETECTION_SRC := src/detection/detector.c src/detection/device_info.c
SECURITY_SRC  := src/security/policy.c src/security/badusb.c src/security/readonly.c
SCANNING_SRC  := src/scanning/file_scan.c
LOGGING_SRC   := src/logging/logger.c src/logging/ipc.c src/logging/report.c
GUI_SRC       := gui/dashboard.c gui/event_parser.c

SRC := $(CORE_SRC) $(DETECTION_SRC) $(SECURITY_SRC) $(SCANNING_SRC) $(LOGGING_SRC)
obj  = $(patsubst %.c,$(OBJDIR)/%.o,$(1))
OBJ := $(call obj,$(SRC))

HAVE_GTK := $(shell pkg-config --exists gtk+-3.0 2>/dev/null && echo yes)
GTK_CFLAGS = $(shell pkg-config --cflags gtk+-3.0)
GTK_LIBS   = $(shell pkg-config --libs gtk+-3.0)

.PHONY: all monitor gui core detection security scanning logging test clean help \
        test-core test-detection test-security test-scanning test-logging \
        test-gui test-integration

all: monitor $(if $(HAVE_GTK),gui)
ifneq ($(HAVE_GTK),yes)
	@echo ">>> GTK3 not found: dashboard skipped (sudo apt install libgtk-3-dev)"
endif

monitor: $(TARGET)

$(TARGET): $(OBJ)
	@mkdir -p $(@D)
	$(CC) $(CS_CFLAGS) $(CFLAGS) -o $@ $^ $(CS_LDFLAGS) $(LDFLAGS)
	@echo ">>> Built $@"

gui: $(GUI)

$(GUI): $(GUI_SRC) gui/event_parser.h
	@mkdir -p $(@D)
	$(CC) -std=gnu11 -Wall -Wextra $(CFLAGS) $(GTK_CFLAGS) -o $@ $(GUI_SRC) $(GTK_LIBS) $(LDFLAGS)
	@echo ">>> Built $@"

$(OBJDIR)/%.o: %.c
	@mkdir -p $(@D)
	$(CC) $(CS_CFLAGS) $(CFLAGS) -MMD -MP -c $< -o $@

# ---------------- module compilation (independent development) -------------
core:      $(call obj,$(CORE_SRC))      ; @echo ">>> Module 1 (core) compiled"
detection: $(call obj,$(DETECTION_SRC)) ; @echo ">>> Module 2 (detection) compiled"
security:  $(call obj,$(SECURITY_SRC))  ; @echo ">>> Module 3 (security) compiled"
scanning:  $(call obj,$(SCANNING_SRC))  ; @echo ">>> Module 4 (scanning) compiled"
logging:   $(call obj,$(LOGGING_SRC))   ; @echo ">>> Module 5 (logging) compiled"

# ------------------------------------------------------------- module tests
define test_rule
$(TBIN)/$(1): tests/$(1).c $(2)
	@mkdir -p $$(@D)
	$$(CC) $$(CS_CFLAGS) $$(CFLAGS) -Itests -Igui -o $$@ $$^ $$(CS_LDFLAGS) $$(LDFLAGS)
endef

$(eval $(call test_rule,test_core,$(call obj,src/core/daemon.c src/core/auth.c)))
$(eval $(call test_rule,test_detection,$(call obj,$(DETECTION_SRC))))
$(eval $(call test_rule,test_security,$(call obj,$(SECURITY_SRC) src/detection/device_info.c)))
$(eval $(call test_rule,test_scanning,$(call obj,$(SCANNING_SRC))))
$(eval $(call test_rule,test_logging,$(call obj,$(LOGGING_SRC))))
$(eval $(call test_rule,test_gui,$(call obj,gui/event_parser.c)))
$(eval $(call test_rule,test_integration,))

test-core:        $(TBIN)/test_core        ; ./$<
test-detection:   $(TBIN)/test_detection   ; ./$<
test-security:    $(TBIN)/test_security    ; ./$<
test-scanning:    $(TBIN)/test_scanning    ; ./$<
test-logging:     $(TBIN)/test_logging     ; ./$<
test-gui:         $(TBIN)/test_gui         ; ./$<
test-integration: $(TARGET) $(TBIN)/test_integration ; ./$(TBIN)/test_integration ./$(TARGET)

test: test-core test-detection test-security test-scanning test-logging test-gui test-integration
	@echo ""
	@echo "==================== ALL TESTS PASSED ===================="

clean:
	rm -rf $(BUILD)

help:
	@sed -n '2,12p' Makefile

-include $(OBJ:.o=.d)
