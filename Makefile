TARGET := iphone:clang:16.5:14.0
ARCHS = arm64 arm64e
THEOS_PACKAGE_SCHEME = rootless
THEOS_DEVICE_IP = 192.168.1.148
USE_OBSCURA = 0
DEBUG = 0
include $(THEOS)/makefiles/common.mk

TWEAK_NAME = iSSBypass
$(TWEAK_NAME)_FILES = Tweak.mm fishhook.c \
	Hooks/Paths.mm \
	Hooks/Prefs.mm \
	Hooks/DYLD.mm \
	Hooks/Network.mm \
	Hooks/File.mm \
	Hooks/Process.mm \
	Hooks/System.mm \
	Hooks/Exec.mm \
	Hooks/Logging.mm \
	Hooks/Misc.mm \
	Hooks/ObjC.mm
$(TWEAK_NAME)_FRAMEWORKS = UIKit Foundation CFNetwork
$(TWEAK_NAME)_CFLAGS = -fobjc-arc -fno-modules -fvisibility=hidden -O1
ifeq ($(USE_OBSCURA),1)
$(TWEAK_NAME)_CFLAGS += -fpass-plugin=$(THEOS_PROJECT_DIR)/obscura/lib/libObscura.dylib \
    -include $(THEOS_PROJECT_DIR)/obscura/include/config.h \
    -DENABLE_ADB -DADB_PROB=100 \
    -DENABLE_ACD -DACD_PROB=100 \
    -DENABLE_CONSTENC -DCONSTENC_DEEP -DCONSTENC_PROB=50 \
    -DENABLE_SPLIT -DSPLIT_NUM=1 \
    -DENABLE_BCF -DBCF_PROB=100 -DBCF_LOOP=1 -DBCF_COND_COMPL=3 \
    -DBCF_JUNKASM -DBCF_JUNKASM_MINNUM=1 -DBCF_JUNKASM_MAXNUM=3 \
    -DENABLE_CFF -DCFF_PROB=100 \
    -DENABLE_SUB -DSUB_PROB=100 -DSUB_LOOP=1 \
    -DENABLE_INDIBRAN -DINDIBRAN_PROB=100 \
    -DL2G_ENABLE -DL2G_PROB=100 -DL2G_DEDUP \
    -DENABLE_STRCRY -DSTRCRY_PROB=100 \
    -DENABLE_FCO -DFCO_PROB=100 -DFCO_HIDE_FW \
    -DENABLE_AH -DAH_PROB=100 \
    -DPRNG_SEED=11
$(TWEAK_NAME)_LDFLAGS += -fuse-ld=$(THEOS_PROJECT_DIR)/obscura/lib/ld.sh
endif
$(TWEAK_NAME)_CXXFLAGS = -std=c++11 -fvisibility=hidden
$(TWEAK_NAME)_LDFLAGS += -Wl,-dead_strip_dylibs -Wl,-x

include $(THEOS_MAKE_PATH)/tweak.mk

SUBPROJECTS += iSSBypassPrefs
include $(THEOS_MAKE_PATH)/aggregate.mk
