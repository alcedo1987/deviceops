#include <jni.h>
#include <stdint.h>
#include "_cgo_export.h"
JNIEXPORT jlong JNICALL Java_com_deviceops_protectedbroker_NativeShim_open(JNIEnv*e,jclass c,jstring dir,jstring apk,jstring pkg,jlong version,jstring signer,jint uid){
 (void)c;if(!dir||!apk||!pkg||!signer)return 0;
 const char*d=(*e)->GetStringUTFChars(e,dir,0);if(!d)return 0;
 const char*a=(*e)->GetStringUTFChars(e,apk,0);if(!a){(*e)->ReleaseStringUTFChars(e,dir,d);return 0;}
 const char*p=(*e)->GetStringUTFChars(e,pkg,0);if(!p){(*e)->ReleaseStringUTFChars(e,dir,d);(*e)->ReleaseStringUTFChars(e,apk,a);return 0;}
 const char*s=(*e)->GetStringUTFChars(e,signer,0);uint64_t result=0;
 if(s)result=shimOpenEmbedded((char*)d,(char*)a,(char*)p,(char*)s,(uint64_t)version,(int)uid);
 if(s)(*e)->ReleaseStringUTFChars(e,signer,s);(*e)->ReleaseStringUTFChars(e,pkg,p);(*e)->ReleaseStringUTFChars(e,apk,a);(*e)->ReleaseStringUTFChars(e,dir,d);return (jlong)result;
}
JNIEXPORT jint JNICALL Java_com_deviceops_protectedbroker_NativeShim_status(JNIEnv*e,jclass c,jlong h){(void)e;(void)c;return shimStatus((uint64_t)h);}
JNIEXPORT jint JNICALL Java_com_deviceops_protectedbroker_NativeShim_submit(JNIEnv*e,jclass c,jlong h,jbyteArray a){(void)c;if(!a)return 3;jsize n=(*e)->GetArrayLength(e,a);if(n<=0||n>131072)return 3;jbyte* p=(*e)->GetByteArrayElements(e,a,0);if(!p)return 3;int s=shimSubmit((uint64_t)h,p,n);(*e)->ReleaseByteArrayElements(e,a,p,JNI_ABORT);return s;}
JNIEXPORT jint JNICALL Java_com_deviceops_protectedbroker_NativeShim_close(JNIEnv*e,jclass c,jlong h){(void)e;(void)c;return shimClose((uint64_t)h);}
