var createFileW = Module.getGlobalExportByName("CreateFileW");

if (createFileW === null) {
    console.log("CreateFileW not found!");
}

console.log("[*] Hooking CreateFileW at:", createFileW);

Interceptor.attach(createFileW, {
    onEnter: function (args) {
        var filename = args[0].readUtf16String();
        console.log("[Frida] CreateFileW called");
        console.log("        Path:", filename);
    }
});
