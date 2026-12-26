TARGET := iphone:clang:latest:15.0
INSTALL_TARGET_PROCESSES = Walmart
ARCHS = arm64 arm64e
THEOS_PACKAGE_SCHEME ?= roothide

include $(THEOS)/makefiles/common.mk

TWEAK_NAME = wmintegrity
wmintegrity_FILES = Tweak.x
wmintegrity_CFLAGS = -fobjc-arc -Wno-deprecated-declarations -Wno-unused-function -O2
wmintegrity_FRAMEWORKS = Foundation UIKit

TOOL_NAME = wmrotate
wmrotate_FILES = wmrotate.m
wmrotate_CFLAGS = -fobjc-arc -Wno-deprecated-declarations -O2
wmrotate_FRAMEWORKS = Foundation

include $(THEOS_MAKE_PATH)/tweak.mk
include $(THEOS_MAKE_PATH)/tool.mk
