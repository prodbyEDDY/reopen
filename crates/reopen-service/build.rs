//! vcruntime140.dll is not a part of Windows: linked dynamically, the service does not even start
//! on a PC where no other program has brought it. (Tauri does the same for the app.)

fn main() {
    static_vcruntime::metabuild();
}
