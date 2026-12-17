################################################################################
# SPDX-License-Identifier: GPL-3.0-only
################################################################################
COMOS_PKG_VERSION = 0.1.0-dev
COMOS_PKG_SITE = $(BR2_EXTERNAL_ELO_OS_PATH)/foundation
COMOS_PKG_SITE_METHOD = local
COMOS_PKG_LICENSE = GPL-3.0-only
COMOS_PKG_LICENSE_FILES = COPYING
COMOS_PKG_DEPENDENCIES = python3 openssl

ifeq ($(BR2_PACKAGE_HOST_RUSTC),y)
COMOS_PKG_DEPENDENCIES += host-rustc
endif

define COMOS_PKG_BUILD_CMDS
	@RUSTC=""; \
	if [ "$(BR2_PACKAGE_HOST_RUSTC)" = "y" ] && [ -x "$(HOST_DIR)/bin/rustc" ]; then \
		RUSTC="$(HOST_DIR)/bin/rustc"; \
	elif [ "$(BR2_x86_64)" = "y" ]; then \
		if command -v rustc >/dev/null 2>&1; then \
			RUSTC="$$(command -v rustc)"; \
		elif [ -x "$$HOME/.cargo/bin/rustc" ]; then \
			RUSTC="$$HOME/.cargo/bin/rustc"; \
		fi; \
	fi; \
	if [ -n "$$RUSTC" ]; then \
		printf '#!/bin/sh\nexec "$(TARGET_CC)" "$$@"\n' > $(@D)/.rustc-linker; \
		chmod 0755 $(@D)/.rustc-linker; \
		"$$RUSTC" --edition=2021 -D warnings -O -C linker="$(@D)/.rustc-linker" \
			$(@D)/tools/comos-pkg-verify.rs -o $(@D)/comos-pkg-verify; \
	else \
		echo "WARNING: rustc unavailable; skipping comos-pkg-verify target build" >&2; \
	fi
endef

define COMOS_PKG_INSTALL_TARGET_CMDS
	$(INSTALL) -D -m 0755 $(@D)/tools/comos-pkg $(TARGET_DIR)/usr/bin/comos-pkg
	$(INSTALL) -D -m 0755 $(@D)/tools/comos-pkg-repo $(TARGET_DIR)/usr/bin/comos-pkg-repo
	$(INSTALL) -D -m 0644 $(@D)/python/pkg_manager.py $(TARGET_DIR)/usr/lib/comos/pkg_manager.py
	$(INSTALL) -D -m 0644 $(@D)/python/elf_closure.py $(TARGET_DIR)/usr/lib/comos/elf_closure.py
	$(INSTALL) -D -m 0644 $(@D)/python/pkg_repo.py $(TARGET_DIR)/usr/lib/comos/pkg_repo.py
	if [ -x $(@D)/comos-pkg-verify ]; then \
		$(INSTALL) -D -m 0755 $(@D)/comos-pkg-verify $(TARGET_DIR)/usr/bin/comos-pkg-verify; \
	fi
	$(INSTALL) -D -m 0755 $(COMOS_PKG_PKGDIR)/S60comos-pkg-repo $(TARGET_DIR)/etc/init.d/S60comos-pkg-repo
endef

$(eval $(generic-package))

