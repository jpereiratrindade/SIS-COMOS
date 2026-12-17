################################################################################
# SPDX-License-Identifier: GPL-3.0-only
################################################################################
COMOS_DEVELOPMENT_VERSION = 0.1.0-exp02
COMOS_DEVELOPMENT_SITE = $(BR2_EXTERNAL_ELO_OS_PATH)/foundation
COMOS_DEVELOPMENT_SITE_METHOD = local
COMOS_DEVELOPMENT_LICENSE = GPL-3.0-only
COMOS_DEVELOPMENT_LICENSE_FILES = COPYING
COMOS_DEVELOPMENT_DEPENDENCIES = python3 git make cmake libcurl ca-certificates sudo

# Upstream Buildroot's cmake package is a CTest-only runtime. For this explicit
# development profile retain cmake and its complete Modules/include tree.
# Hook names are evaluated at install time; other profiles retain upstream policy.
ifeq ($(BR2_PACKAGE_COMOS_DEVELOPMENT),y)
define CMAKE_REMOVE_EXTRA_DATA
	rm -f $(TARGET_DIR)/usr/bin/cpack
	rm -rf $(TARGET_DIR)/usr/share/cmake-$(CMAKE_VERSION_MAJOR)/completions
	rm -rf $(TARGET_DIR)/usr/share/cmake-$(CMAKE_VERSION_MAJOR)/editors
endef
endif

define COMOS_DEVELOPMENT_INSTALL_TARGET_CMDS
	$(INSTALL) -D -m 0755 $(@D)/tools/comos-development-check $(TARGET_DIR)/usr/bin/comos-development-check
endef

$(eval $(generic-package))
