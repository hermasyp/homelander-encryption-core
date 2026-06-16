.PHONY: vectors-test go-binding linux-flutter android

HOST_LIB_DIR := go-binding/lib/linux-x86_64

vectors-test:
	cargo test --workspace

go-binding:
	cargo build -p homelander_encryption_core_ffi_c --release
	mkdir -p $(HOST_LIB_DIR)
	cp target/release/libhomelander_encryption_core_ffi_c.a $(HOST_LIB_DIR)/
	cp target/release/libhomelander_encryption_core_ffi_c.so $(HOST_LIB_DIR)/

linux-flutter:
	cargo build -p homelander_encryption_core_ffi_flutter --release
	mkdir -p flutter-binding/linux
	cp target/release/libhomelander_encryption_core_ffi_flutter.so flutter-binding/linux/

android:
	cargo ndk -t arm64-v8a -t x86_64 -o flutter-binding/android/src/main/jniLibs build -p homelander_encryption_core_ffi_flutter --release
