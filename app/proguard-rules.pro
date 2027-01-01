# OpenVoWiFi Release R8 / ProGuard 裁剪规则
# 本项目无反射序列化框架，可安全启用 R8 全量代码与资源裁剪（大幅移除未使用的 material-icons-extended 图标）

-keepattributes SourceFile,LineNumberTable
-renamesourcefileattribute SourceFile

# 保护 Android OMAPI 与安全元件相关框架接口
-dontwarn android.se.omapi.**
-keep class android.se.omapi.** { *; }

# 保护 argon2kt JNI 原生接口与枚举参数
-keep class com.lambdapioneer.argon2kt.** { *; }
-keepclasseswithmembernames class * {
    native <methods>;
}
