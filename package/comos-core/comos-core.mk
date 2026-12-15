################################################################################
# SPDX-License-Identifier: GPL-3.0-only
# comos-core
################################################################################
COMOS_CORE_VERSION = 0.1.0-alpha.1
COMOS_CORE_SITE = $(BR2_EXTERNAL_ELO_OS_PATH)/package/comos-core/src
COMOS_CORE_SITE_METHOD = local
COMOS_CORE_LICENSE = GPL-3.0-only
COMOS_CORE_LICENSE_FILES = COPYING

define COMOS_CORE_BUILD_CMDS
	$(TARGET_MAKE_ENV) $(TARGET_CXX) $(TARGET_CXXFLAGS) -std=c++17 -O2 -Wall -Wextra -Wpedantic $(@D)/comos.cpp $(TARGET_LDFLAGS) -o $(@D)/comos-core
endef

define COMOS_CORE_INSTALL_TARGET_CMDS
	$(INSTALL) -D -m 0755 $(@D)/comos-core $(TARGET_DIR)/usr/bin/comos-core
endef

$(eval $(generic-package))
