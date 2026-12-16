include $(sort $(wildcard $(BR2_EXTERNAL_ELO_OS_PATH)/package/*/*.mk))
# Buildroot's host RPATH sanitizer excludes this directory through its environment.
# Preserve the downloaded compiler/sysroot instead of rewriting its ELF files.
export TOOLCHAIN_EXTERNAL_DOWNLOAD_INSTALL_DIR
