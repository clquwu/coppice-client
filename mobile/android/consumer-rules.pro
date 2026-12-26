# Native callbacks look up these exact names and signatures.
-keep class org.coppice.client.CoppiceKeyStore {
    public byte[] read(java.lang.String);
    public boolean compareExchange(java.lang.String, byte[], byte[]);
    public boolean delete(java.lang.String, byte[]);
}
-keep class org.coppice.client.CoppiceNative { *; }
-keep class org.coppice.client.CoppiceFailure { public <init>(int, java.lang.String); }
-keepclassmembers class * implements org.coppice.client.CoppiceKeyProvider {
    public byte[] read(java.lang.String);
    public boolean compareExchange(java.lang.String, byte[], byte[]);
    public boolean delete(java.lang.String, byte[]);
}
-keepclassmembers class * implements org.coppice.client.CoppiceByteTransport {
    public byte[] exchange(int, byte[], byte[]);
}
-keepclassmembers class * implements org.coppice.client.CoppiceApprovalPolicy {
    public boolean authorize(byte[]);
}
# The rules above only cover classes that exist before shrinking. Callbacks passed as Kotlin or Java
# lambdas get their class from R8 itself, and lose a method that no Java code calls. Keeping the
# interfaces' own methods keeps them there too.
-keep interface org.coppice.client.CoppiceKeyProvider { *; }
-keep interface org.coppice.client.CoppiceByteTransport { *; }
-keep interface org.coppice.client.CoppiceApprovalPolicy { *; }
