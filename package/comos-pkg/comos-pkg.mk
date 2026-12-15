################################################################################
# SPDX-License-Identifier: GPL-3.0-only
################################################################################
COMOS_PKG_VERSION = 0.1.0-dev
COMOS_PKG_SITE = $(BR2_EXTERNAL_ELO_OS_PATH)/foundation
COMOS_PKG_SITE_METHOD = local
COMOS_PKG_LICENSE = GPL-3.0-only
COMOS_PKG_LICENSE_FILES = COPYING
COMOS_PKG_DEPENDENCIES = python3 openssl

define COMOS_PKG_INSTALL_TARGET_CMDS
	$(INSTALL) -D -m 0755 $(@D)/tools/comos-pkg $(TARGET_DIR)/usr/bin/comos-pkg
	$(INSTALL) -D -m 0644 $(@D)/python/pkg_manager.py $(TARGET_DIR)/usr/lib/comos/pkg_manager.py
endef

$(eval $(generic-package))

