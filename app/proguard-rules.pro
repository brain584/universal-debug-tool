# Add project specific ProGuard rules here.
# You can control the set of applied configuration files using the
# proguardFiles setting in build.gradle.
#
# For more details, see
#   http://developer.android.com/guide/developing/tools/proguard.html

# If your project uses WebView with JS, uncomment the following
# and specify the fully qualified class name to the JavaScript interface
# class:
#-keepclassmembers class fqcn.of.javascript.interface.for.webview {
#   public *;
#}

# Uncomment this to preserve the line number information for
# debugging stack traces.
#-keepattributes SourceFile,LineNumberTable

# If you keep the line number information, uncomment this to
# hide the original source file name.
#-renamesourcefileattribute SourceFile
# ─────────────────────────────────────────────────────────────
#  ATrace：release 开 R8 后必须保留的名字
# ─────────────────────────────────────────────────────────────
# JNI：native 方法名由 C 侧按 Java_<类名>_<方法> 查找，类名/方法名都不能被改
-keepclasseswithmembernames class * { native <methods>; }
-keep class com.Alive.Trace.overlay.NativeBridge { *; }
# 由 native 反向调用的静态方法（脚本菜单/实时日志回调落点）
-keep class com.Alive.Trace.overlay.UiBridge { *; }
# Manifest 里注册的组件
-keep class com.Alive.Trace.MainActivity { *; }
-keep class com.Alive.Trace.AboutActivity { *; }
-keep class com.Alive.Trace.CopyActivity { *; }
-keep public class * extends android.app.Activity
# org.json 在部分 ROM 上是系统实现，R8 会警告
-dontwarn org.json.**
-keepattributes Signature,InnerClasses,EnclosingMethod,*Annotation*
