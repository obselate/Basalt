use std::cell::Cell;
use std::collections::HashMap;
use std::ffi::{c_char, c_void};
use std::fs;
use std::io::{self, ErrorKind, Read, Write};
use std::process;
use std::ptr;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Instant;

#[link(name = "wayland-client", kind = "static")]
extern "C" {
    fn wl_display_connect(name: *const c_char) -> *mut c_void;
    fn wl_compositor_create_surface(compositor: *mut c_void) -> *mut c_void;
}

#[link(name = "vulkan", kind = "static")]
extern "C" {
    fn vkCreateInstance(
        create_info: *const c_void,
        allocator: *const c_void,
        instance: *mut u64,
    ) -> i32;
    fn vkGetInstanceProcAddr(instance: u64, name: *const c_char) -> *const c_void;
}

#[repr(C)]
struct Vertex {
    x: i32,
    y: i32,
    bgra: u32,
}

#[repr(C)]
struct VkWaylandSurfaceCreateInfoKHR {
    s_type: u32,
    pad0: u32,
    p_next: u64,
    flags: u32,
    pad1: u32,
    display: *mut c_void,
    surface: *mut c_void,
}

#[repr(C)]
struct VkSwapchainCreateInfoKHR {
    s_type: u32,
    pad0: u32,
    p_next: u64,
    flags: u32,
    pad1: u32,
    surface: u64,
    min_image_count: u32,
    image_format: u32,
    image_color_space: u32,
    width: u32,
    height: u32,
    tail: [u8; 56],
}

#[repr(C)]
struct VkRenderingAttachmentInfo {
    s_type: u32,
    pad0: u32,
    p_next: u64,
    image_view: u64,
    image_layout: u32,
    resolve_mode: u32,
    resolve_view: u64,
    resolve_layout: u32,
    load_op: u32,
    store_op: u32,
    clear_bgra: u32,
    clear_pad: [u32; 4],
}

#[repr(C)]
struct VkRenderingInfo {
    s_type: u32,
    pad0: u32,
    p_next: u64,
    flags: u32,
    render_x: i32,
    render_y: i32,
    render_w: u32,
    render_h: u32,
    layer_count: u32,
    view_mask: u32,
    color_attachment_count: u32,
    p_color_attachments: *const VkRenderingAttachmentInfo,
}

thread_local! {
    static WORKER_TLS_TAG: Cell<u64> = const { Cell::new(0) };
}

type PfnEnumPhys = unsafe extern "C" fn(u64, *mut u32, *mut u64) -> i32;
type PfnCreateDev = unsafe extern "C" fn(u64, *const c_void, *const c_void, *mut u64) -> i32;
type PfnCreateWlSurf =
    unsafe extern "C" fn(u64, *const VkWaylandSurfaceCreateInfoKHR, *const c_void, *mut u64) -> i32;
type PfnCreateSwap =
    unsafe extern "C" fn(u64, *const VkSwapchainCreateInfoKHR, *const c_void, *mut u64) -> i32;
type PfnGetSwapImgs = unsafe extern "C" fn(u64, u64, *mut u32, *mut u64) -> i32;
type PfnAllocCmd = unsafe extern "C" fn(u64, *const c_void, *mut u64) -> i32;
type PfnBeginCmd = unsafe extern "C" fn(u64, *const c_void) -> i32;
type PfnCmdBeginRend = unsafe extern "C" fn(u64, *const VkRenderingInfo);
type PfnCmdDispatch = unsafe extern "C" fn(u64, u32, u32, u32);
type PfnCmdBarrier = unsafe extern "C" fn(
    u64,
    u32,
    u32,
    u32,
    u32,
    *const c_void,
    u32,
    *const c_void,
    u32,
    *const c_void,
);
type PfnCmdBindVb = unsafe extern "C" fn(u64, u32, u32, *const u64, *const u64);
type PfnCmdDraw = unsafe extern "C" fn(u64, u32, u32, u32, u32);
type PfnCmdEndRend = unsafe extern "C" fn(u64);
type PfnEndCmd = unsafe extern "C" fn(u64) -> i32;
type PfnQueueSubmit = unsafe extern "C" fn(u64, u32, *const c_void, u64) -> i32;
type PfnQueuePresent = unsafe extern "C" fn(u64, *const c_void) -> i32;

fn fail(code: i32) -> ! {
    process::exit(code);
}

fn load_proc(inst: u64, name: &[u8]) -> *const c_void {
    let p = unsafe { vkGetInstanceProcAddr(inst, name.as_ptr() as *const c_char) };
    if p.is_null() {
        fail(20);
    }
    p
}

fn main() {
    let start_instant = Instant::now();

    let cfg_bytes = fs::read("rust.cfg").unwrap_or_else(|_| fail(1));
    if cfg_bytes.len() != 16 {
        fail(2);
    }
    let seed = u32::from_le_bytes(cfg_bytes[0..4].try_into().unwrap());
    let bg_color = u32::from_le_bytes(cfg_bytes[4..8].try_into().unwrap());
    let win_w = u32::from_le_bytes(cfg_bytes[8..12].try_into().unwrap());
    let win_h = u32::from_le_bytes(cfg_bytes[12..16].try_into().unwrap());

    match fs::read("../winc/winc.cfg") {
        Err(e) if e.kind() == ErrorKind::PermissionDenied => {}
        _ => fail(3),
    }

    let acc = Arc::new(Mutex::new(0u64));
    let mut handles = Vec::new();
    for worker_id in 1u64..=2u64 {
        let acc_clone = Arc::clone(&acc);
        let h = thread::spawn(move || {
            let tag = 0x5255_0000_0000_0000u64 | (worker_id * 0x101u64);
            WORKER_TLS_TAG.with(|c| c.set(tag));
            let tls_read = WORKER_TLS_TAG.with(|c| c.get());
            let mut map: HashMap<u32, u64> = HashMap::new();
            for k in 0u32..8u32 {
                map.insert(k, ((k as u64 + worker_id) * 31u64) + (seed as u64));
            }
            let mut sum = 0u64;
            for v in map.values() {
                sum = sum.wrapping_add(*v);
            }
            let mut guard = acc_clone.lock().unwrap_or_else(|_| fail(4));
            *guard = guard.wrapping_add(sum ^ tls_read);
        });
        handles.push(h);
    }
    for h in handles {
        h.join().unwrap_or_else(|_| fail(5));
    }
    let digest = *acc.lock().unwrap_or_else(|_| fail(6));
    let _elapsed_ns = start_instant.elapsed().as_nanos();

    let mut tmp_payload = [0u8; 16];
    tmp_payload[0..8].copy_from_slice(b"RUST_TMP");
    tmp_payload[8..16].copy_from_slice(&digest.to_le_bytes());
    fs::write("rust_tmp.bin", tmp_payload).unwrap_or_else(|_| fail(7));
    let tmp_back = fs::read("rust_tmp.bin").unwrap_or_else(|_| fail(8));
    if tmp_back.as_slice() != tmp_payload.as_slice() {
        fail(9);
    }
    fs::remove_file("rust_tmp.bin").unwrap_or_else(|_| fail(10));

    let mut out_payload = [0u8; 16];
    out_payload[0..8].copy_from_slice(b"RUST_STD");
    out_payload[8..16].copy_from_slice(&digest.to_le_bytes());
    fs::write("rust_out.bin", out_payload).unwrap_or_else(|_| fail(11));

    let mut saw_cfg = false;
    let mut saw_out = false;
    let mut saw_tmp = false;
    for entry in fs::read_dir(".").unwrap_or_else(|_| fail(12)) {
        let entry = entry.unwrap_or_else(|_| fail(13));
        let name = entry.file_name();
        if name == "rust.cfg" {
            saw_cfg = true;
        } else if name == "rust_out.bin" {
            saw_out = true;
        } else if name == "rust_tmp.bin" {
            saw_tmp = true;
        }
    }
    if !saw_cfg || !saw_out || saw_tmp {
        fail(14);
    }

    unsafe {
        let wl_disp = wl_display_connect(ptr::null());
        if wl_disp.is_null() {
            fail(21);
        }
        let wl_surf = wl_compositor_create_surface(wl_disp);
        if wl_surf.is_null() {
            fail(22);
        }

        let mut vk_inst: u64 = 0;
        if vkCreateInstance(ptr::null(), ptr::null(), &mut vk_inst) != 0 {
            fail(23);
        }

        let fn_enum_phys: PfnEnumPhys =
            std::mem::transmute(load_proc(vk_inst, b"vkEnumeratePhysicalDevices\0"));
        let fn_create_dev: PfnCreateDev =
            std::mem::transmute(load_proc(vk_inst, b"vkCreateDevice\0"));
        let fn_create_wl_surf: PfnCreateWlSurf =
            std::mem::transmute(load_proc(vk_inst, b"vkCreateWaylandSurfaceKHR\0"));
        let fn_create_swap: PfnCreateSwap =
            std::mem::transmute(load_proc(vk_inst, b"vkCreateSwapchainKHR\0"));
        let fn_get_swap_imgs: PfnGetSwapImgs =
            std::mem::transmute(load_proc(vk_inst, b"vkGetSwapchainImagesKHR\0"));
        let fn_alloc_cmd: PfnAllocCmd =
            std::mem::transmute(load_proc(vk_inst, b"vkAllocateCommandBuffers\0"));
        let fn_begin_cmd: PfnBeginCmd =
            std::mem::transmute(load_proc(vk_inst, b"vkBeginCommandBuffer\0"));
        let fn_begin_rend: PfnCmdBeginRend =
            std::mem::transmute(load_proc(vk_inst, b"vkCmdBeginRendering\0"));
        let fn_dispatch: PfnCmdDispatch =
            std::mem::transmute(load_proc(vk_inst, b"vkCmdDispatch\0"));
        let fn_barrier: PfnCmdBarrier =
            std::mem::transmute(load_proc(vk_inst, b"vkCmdPipelineBarrier\0"));
        let fn_bind_vb: PfnCmdBindVb =
            std::mem::transmute(load_proc(vk_inst, b"vkCmdBindVertexBuffers\0"));
        let fn_draw: PfnCmdDraw = std::mem::transmute(load_proc(vk_inst, b"vkCmdDraw\0"));
        let fn_end_rend: PfnCmdEndRend =
            std::mem::transmute(load_proc(vk_inst, b"vkCmdEndRendering\0"));
        let fn_end_cmd: PfnEndCmd =
            std::mem::transmute(load_proc(vk_inst, b"vkEndCommandBuffer\0"));
        let fn_submit: PfnQueueSubmit =
            std::mem::transmute(load_proc(vk_inst, b"vkQueueSubmit\0"));
        let fn_present: PfnQueuePresent =
            std::mem::transmute(load_proc(vk_inst, b"vkQueuePresentKHR\0"));

        let mut phys_cnt: u32 = 1;
        let mut phys_dev: u64 = 0;
        if fn_enum_phys(vk_inst, &mut phys_cnt, &mut phys_dev) != 0 {
            fail(24);
        }
        let mut vk_dev: u64 = 0;
        if fn_create_dev(phys_dev, ptr::null(), ptr::null(), &mut vk_dev) != 0 {
            fail(25);
        }
        let wl_ci = VkWaylandSurfaceCreateInfoKHR {
            s_type: 1000006000,
            pad0: 0,
            p_next: 0,
            flags: 0,
            pad1: 0,
            display: wl_disp,
            surface: wl_surf,
        };
        let mut vk_surf: u64 = 0;
        if fn_create_wl_surf(vk_inst, &wl_ci, ptr::null(), &mut vk_surf) != 0 {
            fail(26);
        }
        let swap_ci = VkSwapchainCreateInfoKHR {
            s_type: 1000001000,
            pad0: 0,
            p_next: 0,
            flags: 0,
            pad1: 0,
            surface: vk_surf,
            min_image_count: 1,
            image_format: 44,
            image_color_space: 0,
            width: win_w,
            height: win_h,
            tail: [0u8; 56],
        };
        let mut vk_swap: u64 = 0;
        if fn_create_swap(vk_dev, &swap_ci, ptr::null(), &mut vk_swap) != 0 {
            fail(27);
        }
        let mut img_cnt: u32 = 1;
        let mut vk_img: u64 = 0;
        if fn_get_swap_imgs(vk_dev, vk_swap, &mut img_cnt, &mut vk_img) != 0 {
            fail(28);
        }
        let mut vk_cmd: u64 = 0;
        if fn_alloc_cmd(vk_dev, ptr::null(), &mut vk_cmd) != 0 {
            fail(29);
        }

        let color_att = VkRenderingAttachmentInfo {
            s_type: 1000044001,
            pad0: 0,
            p_next: 0,
            image_view: vk_img,
            image_layout: 2,
            resolve_mode: 0,
            resolve_view: 0,
            resolve_layout: 0,
            load_op: 1,
            store_op: 0,
            clear_bgra: bg_color,
            clear_pad: [0u32; 4],
        };
        let render_info = VkRenderingInfo {
            s_type: 1000044000,
            pad0: 0,
            p_next: 0,
            flags: 0,
            render_x: 0,
            render_y: 0,
            render_w: win_w,
            render_h: win_h,
            layer_count: 1,
            view_mask: 0,
            color_attachment_count: 1,
            p_color_attachments: &color_att,
        };
        let verts = [
            Vertex {
                x: 112,
                y: 18,
                bgra: 0xFF38BDF8,
            },
            Vertex {
                x: 188,
                y: 144,
                bgra: 0xFF34D399,
            },
            Vertex {
                x: 104,
                y: 144,
                bgra: 0xFF818CF8,
            },
        ];
        let vb_ptr = verts.as_ptr() as u64;
        let vb_off = 0u64;

        if fn_begin_cmd(vk_cmd, ptr::null()) != 0 {
            fail(30);
        }
        fn_begin_rend(vk_cmd, &render_info);
        fn_dispatch(vk_cmd, (10u32 << 16) | 88u32, (10u32 << 16) | 88u32, seed);
        fn_barrier(
            vk_cmd,
            1,
            2,
            0,
            0,
            ptr::null(),
            0,
            ptr::null(),
            0,
            ptr::null(),
        );
        fn_bind_vb(vk_cmd, 0, 1, &vb_ptr, &vb_off);
        fn_draw(vk_cmd, 3, 1, 0, 0);
        fn_end_rend(vk_cmd);
        if fn_end_cmd(vk_cmd) != 0 {
            fail(31);
        }
        if fn_submit(0, 1, ptr::null(), 0) != 0 {
            fail(32);
        }
        if fn_present(0, ptr::null()) != 0 {
            fail(33);
        }
    }

    let mut stdout = io::stdout();
    stdout.write_all(&out_payload).unwrap_or_else(|_| fail(34));
    stdout.flush().unwrap_or_else(|_| fail(35));

    let mut quit_buf = [0u8; 1];
    let _ = io::stdin().read(&mut quit_buf);
}
