TARGET := iphone:clang:latest:15.0
INSTALL_TARGET_PROCESSES = Walmart
ARCHS = arm64 arm64e
THEOS_PACKAGE_SCHEME ?= roothide

include $(THEOS)/makefiles/common.mk

TWEAK_NAME = wmintegrity

wmintegrity_FILES = wmintegrity.m
wmintegrity_CFLAGS = -fobjc-arc -Wno-deprecated-declarations -Wno-unused-function -O2
wmintegrity_FRAMEWORKS = Foundation
wmintegrity_LIBRARIES = substrate

include $(THEOS_MAKE_PATH)/tweak.mk
