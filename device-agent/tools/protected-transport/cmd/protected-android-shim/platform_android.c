//go:build android && cgo && rs4dev && ad5platform

#include <jni.h>
#include <stdlib.h>
#include "_cgo_export.h"
JNIEXPORT jstring JNICALL Java_com_deviceops_protectedbroker_NativeShim_platformInfo(JNIEnv*e,jclass c){(void)c;char*s=shimPlatformInfo();jstring r=(*e)->NewStringUTF(e,s);free(s);return r;}
