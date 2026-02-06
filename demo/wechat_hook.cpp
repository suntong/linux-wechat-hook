#include <iostream>
#include <unistd.h>
#include <string.h>
#include <fcntl.h>
#include <errno.h>
#include <cctype>

#include <sys/user.h>
#include <sys/mman.h>
#include <sys/uio.h>

#include "target/targetopt.h"
#include "log/log.h"

//=============================================================================
// HOOK CONFIGURATION
//=============================================================================
#define WECHAT_OFFSET 0x5caeceb

// movabs rax, imm64 (10 bytes) + jmp rax (2 bytes) = 12 bytes
#define JMP_STUB_SIZE 12

// Hook offset into WeChat binary - target instruction address (relative to base)
// Target location analysis for current version:
//    b202ceb: 85 ed                test   %ebp,%ebp        ; 2 bytes
//    b202ced: 0f 9f c3             setg   %bl              ; 3 bytes
//    b202cf0: 48 8d 7c 24 10       lea    0x10(%rsp),%rdi  ; 5 bytes
//    b202cf5: e8 e6 f7 ff ff       call   55555b2024e0     ; 5 bytes
// Total: 15 bytes of instructions to relocate
// Size of original instructions to relocate to trampoline
// Must be >= 12 (hook size) and end on instruction boundary
// We must relocate this bytes to preserve complete instructions
#define WECHAT_HOOK_BYTES 15

//=============================================================================
// HOOK INITIALIZATION - Called when library is loaded via LD_PRELOAD
//=============================================================================
void __attribute__((constructor)) wechat_hook_init(void) {
  /*

  Init Actions:

    Find the base address of the wechat binary and libX.so
    Find 2nd NOP sleds (32 consecutive 0x90 bytes) in libX.so to use as trampoline
    Hook the instruction at WECHAT_OFFSET by:
        Relocating the instructions to the second NOP sled (trampoline)
        Replacing the original instructions with a jump to the first NOP sled
        The first NOP sled fall-throuh to the hook function
        After the trampoline code, it then jumps back to wechat to continue its normal operations

  Execution Flow Diagram:

    WeChat code at WECHAT_OFFSET
          |
          v (patched to jump)
    first_nop_cmd_addr (16 NOPs)
          |
          v
    Save all registers
          |
          v
    wechat_hook_run() -> wechat_hook_core()
          |
          v
    Restore all registers
          |
          v
    second_nop_cmd_addr (TRAMPOLINE):
      - Execute original WeChat code at WECHAT_OFFSET
      - Jump back to WECHAT_OFFSET + 15
          |
          v
    Continue WeChat execution

   */

  printf("Dynamic library loaded: Running initialization.\n");
  lmc::Logger::setLevel(LogLevel::all);

  // Read process memory maps to find base addresses
  TargetMaps target(getpid());
  Elf64_Addr wechat_baseaddr = 0;      // Base address of WeChat executable
  Elf64_Addr libx_baseaddr = 0;         // Base address of our hook library (libX.so)
  Elf64_Addr first_nop_cmd_addr = 0;    // Entry point NOP sled (hook entry)
  Elf64_Addr second_nop_cmd_addr = 0;   // Trampoline NOP sled (displaced code + return)

  if (target.readTargetAllMaps())
  {
    auto &maps = target.getMapInfo();
    //---------------------------------------------------------------------
    // Step 1: Find base addresses of WeChat and our hook library
    //---------------------------------------------------------------------
    for (auto &m : maps)
    {
      if (m.first.find("wechat") != std::string::npos)
      {
        wechat_baseaddr = m.second;
        LOGGER_INFO << m.first << " :: " << LogFormat::addr << m.second;
      }

      if (m.first.find("libX.so") != std::string::npos)
      {
        libx_baseaddr = m.second;
        LOGGER_INFO << m.first << " :: " << LogFormat::addr << m.second;
      }
    }

    //---------------------------------------------------------------------
    // Step 2: Search for two 16-byte NOP sleds in our hook library
    // - First NOP sled: Hook entry point (wechat_hook function start)
    // - Second NOP sled: Trampoline (holds displaced instructions + jump back)
    //---------------------------------------------------------------------
    unsigned char buffer[16] = {0x90};
    memset(buffer, 0x90, sizeof(buffer));

    unsigned char *nop_cmd_byte = (unsigned char *)libx_baseaddr;
    for (int i = 0; i < 0x1000000; i++)
    {
      // Check for 16 consecutive NOP bytes
      if (!memcmp(&nop_cmd_byte[i], buffer, sizeof(buffer)))
      {
        if (first_nop_cmd_addr)
        {
          // Found second NOP sled - this will be our trampoline
          second_nop_cmd_addr = (Elf64_Addr)&nop_cmd_byte[i];
          LOGGER_INFO << "second search successful   " << LogFormat::addr << second_nop_cmd_addr;
          break;
        } else {
          // Found first NOP sled - this is where WeChat will jump to
          first_nop_cmd_addr = (Elf64_Addr)&nop_cmd_byte[i];
          LOGGER_INFO << "first search successful   " << LogFormat::addr << first_nop_cmd_addr;
          i += 16;  // Skip past this sled to find the next one
          continue;
        }
      }
    }

    //---------------------------------------------------------------------
    // Step 3: Make memory regions writable for patching
    //---------------------------------------------------------------------
    if (mprotect((void *)(wechat_baseaddr & ~0xFFF), 0x1000000, PROT_WRITE | PROT_READ | PROT_EXEC) < 0)
    {
      LOGGER_INFO << "mprotect wechat (RWX) failed";
    }

    if (mprotect((void *)(libx_baseaddr & ~0xFFF), 0x10000, PROT_WRITE | PROT_READ | PROT_EXEC) < 0)
    {
      LOGGER_INFO << "mprotect libx (RWX) failed";
    }

    //---------------------------------------------------------------------
    // Step 4: Build the TRAMPOLINE at second_nop_cmd_addr
    //---------------------------------------------------------------------

    // Copy 15 bytes of original instructions to trampoline
    memcpy((unsigned char *)second_nop_cmd_addr,
           (unsigned char *)wechat_baseaddr + WECHAT_OFFSET,
           WECHAT_HOOK_BYTES);

    // Build: movabs $return_address, %rax
    // Machine code: 48 b8 <8-byte immediate>
    // Return address is right after the relocated instructions in WeChat
    unsigned char movabs_wechat_buffer[10];
    Elf64_Addr wechat_hook_point_addr = (Elf64_Addr)wechat_baseaddr + WECHAT_OFFSET + WECHAT_HOOK_BYTES;
    movabs_wechat_buffer[0] = 0x48;  // REX.W
    movabs_wechat_buffer[1] = 0xb8;  // MOV RAX, imm64
    memcpy(&movabs_wechat_buffer[2], &wechat_hook_point_addr, 8);
    memcpy((unsigned char *)second_nop_cmd_addr + WECHAT_HOOK_BYTES, movabs_wechat_buffer, 10);

    unsigned char jmp_wechat_buffer[2] = {0xff, 0xe0}; // jmp *%rax
    memcpy((unsigned char *)second_nop_cmd_addr + WECHAT_HOOK_BYTES + 10, jmp_wechat_buffer, 2);

    //---------------------------------------------------------------------
    // Step 5: Patch the HOOK POINT in WeChat
    // Replace original instructions with jump to our hook entry
    //
    //   movabs rax, first_nop_cmd_addr
    //   jmp    rax
    //   [optional NOP padding for the remainder of WECHAT_HOOK_BYTES]

    // This completely replaces the first WECHAT_HOOK_BYTES bytes at
    // WECHAT_OFFSET. Any extra bytes beyond the 12-byte jump stub are
    // filled with NOP so we never execute a partially decoded instruction.
    //---------------------------------------------------------------------
    unsigned char movabs_buffer[10] = {0x48, 0xb8};
    memcpy(&movabs_buffer[2], &first_nop_cmd_addr, 8);
    memcpy((unsigned char *)wechat_baseaddr + WECHAT_OFFSET, movabs_buffer, 10);

    unsigned char jmp_buffer[2] = {0xff, 0xe0};
    memcpy((unsigned char *)wechat_baseaddr + WECHAT_OFFSET + 10, jmp_buffer, 2);

    // Pad any remaining bytes (if WECHAT_HOOK_BYTES > 12) with NOPs so that
    // the whole overwritten region is clean and we don't leave remnants of
    // a partially executed instruction.
    if (WECHAT_HOOK_BYTES > JMP_STUB_SIZE) {
      memset((unsigned char *)wechat_baseaddr + WECHAT_OFFSET + JMP_STUB_SIZE, 0x90, WECHAT_HOOK_BYTES - JMP_STUB_SIZE);
    }

    //---------------------------------------------------------------------
    // Step 6: Restore original memory protections
    //---------------------------------------------------------------------
    if (mprotect((void *)(wechat_baseaddr & ~0xFFF), 0x1000000, PROT_READ | PROT_EXEC) < 0)
    {
      LOGGER_INFO << "mprotect wechat (RX) failed";
    }

    if (mprotect((void *)(libx_baseaddr & ~0xFFF), 0x10000, PROT_READ | PROT_EXEC) < 0)
    {
      LOGGER_INFO << "mprotect libx (RX) failed";
    }
  }
}


/*
 * Validate pointer is in user space range
 */
static inline bool is_valid_user_ptr(uint64_t addr) {
  return (addr >= 0x10000 && addr < 0x7fffffffffff);
}

/*
 * Try to safely read memory. Returns true if readable.
 */
static inline bool safe_memread(const void *addr, void *buf, size_t len) {
    struct iovec local_iov = {(void*)buf, len};
    struct iovec remote_iov = {(void*)addr, len};
    return (process_vm_readv(getpid(), &local_iov, 1, &remote_iov, 1, 0) == (ssize_t)len);
}

template <typename T>
static inline bool safe_read_value(uint64_t addr, T *out) {
  return safe_memread((const void *)addr, out, sizeof(T));
}

/*
 * Dump a register value and, if it looks like a user pointer,
 * the first 16 bytes at that address in hex.
 */
static inline void dump_reg_and_mem(const char *name, uint64_t val) {
  LOGGER_INFO << "  " << name << "  " << LogFormat::addr << val;
  if (!is_valid_user_ptr(val)) return;
  unsigned char buf[16];
  if (!safe_memread((const void *)val, buf, sizeof(buf))) return;

  char hex_buf[50] = {0}; // Max: 16 * 3 = 48 plus a null terminator
  for (int i = 0; i < 16; i++) sprintf(hex_buf + strlen(hex_buf), "%02x ", buf[i]);
  LOGGER_INFO << "    [ " << hex_buf << "]";

  // Additional probing: if it looks like a string, print it
  // NOTE: Do not directly dereference 'val' as a char*; read safely instead.
  if (buf[0] != 0 && isprint((unsigned char)buf[0])) {
    char str_buf[256];
    if (safe_memread((const void *)val, str_buf, sizeof(str_buf) - 1)) {
      str_buf[sizeof(str_buf) - 1] = '\0';
      LOGGER_INFO << "    (as string: \"" << str_buf << "\")";
    }
  }
}

/*
 * Dump new message specific info from r14 (Message Object) and rbx (Source Buffer)
 */
static inline void dump_message_info(struct user_regs_struct *regs) {
  uint64_t msg_base = regs->r12; // for regs->r14;
  uint64_t src_base = regs->rbx;
  uint64_t stack_base = regs->rsp;

  if (!is_valid_user_ptr(msg_base) || !is_valid_user_ptr(src_base)) return;

  LOGGER_INFO << "   --- Message Struct at " << LogFormat::addr << msg_base << " ---";

  uint32_t primary_len = 0;
  if (safe_read_value<uint32_t>(msg_base + 0x1d, &primary_len)) {
    LOGGER_INFO << "  Primary Length (0x1d(%r14)): " << primary_len;
  }

  uint32_t aux_len = 0;
  if (safe_read_value<uint32_t>(msg_base + 0x2a, &aux_len)) {
    LOGGER_INFO << "  Aux Length (0x2a(%r14)): " << aux_len;
  }

  uint8_t lifecycle_flag = 0;
  if (safe_read_value<uint8_t>(msg_base + 0x1, &lifecycle_flag)) {
    LOGGER_INFO << "  Lifecycle Flag (0x1(%r14)): " << (int)lifecycle_flag;
  }

  uint64_t sender_id = 0;
  if (safe_read_value<uint64_t>(msg_base + 0x4, &sender_id)) {
    dump_reg_and_mem("Sender ID (0x4(%r14))", sender_id);
  }

  uint16_t msg_type = 0;
  if (safe_read_value<uint16_t>(msg_base + 0x1b, &msg_type)) {
    LOGGER_INFO << "  Message Type (0x1b(%r14)): " << msg_type;
  }

  uint16_t subtype = 0;
  if (safe_read_value<uint16_t>(msg_base + 0x27, &subtype)) {
    LOGGER_INFO << "  Subtype/Sequence (0x27(%r14)): " << subtype;
  }

  uint16_t aux_type = 0;
  if (safe_read_value<uint16_t>(msg_base + 0x25, &aux_type)) {
    LOGGER_INFO << "  Aux Type/Width (0x25(%r14)): " << aux_type;
  }

  uint16_t timestamp_low = 0;
  if (safe_read_value<uint16_t>(msg_base + 0x35, &timestamp_low)) {
    LOGGER_INFO << "  Timestamp Low (0x35(%r14)): " << timestamp_low;
  }

  uint16_t timestamp_high = 0;
  if (safe_read_value<uint16_t>(msg_base + 0x37, &timestamp_high)) {
    LOGGER_INFO << "  Timestamp High (0x37(%r14)): " << timestamp_high;
  }

  uint8_t content_flag = 0;
  if (safe_read_value<uint8_t>(msg_base + 0x29, &content_flag)) {
    LOGGER_INFO << "  Content Flag (0x29(%r14)): " << (int)content_flag;
  }

  uint8_t preview_len = 0;
  if (safe_read_value<uint8_t>(msg_base + 0x3, &preview_len)) {
    LOGGER_INFO << "  Preview Length (0x3(%r14)): " << (int)preview_len;
  }

  uint64_t preview_ptr = msg_base + 0xc;
  dump_reg_and_mem("Preview Body (0xc(%r14))", preview_ptr);

  uint8_t body_flag = 0;
  if (safe_read_value<uint8_t>(src_base + 0x60, &body_flag)) {
    LOGGER_INFO << "  Body Flag (0x60(%rbx)): " << (int)body_flag;
    bool is_large = (body_flag & 0x1);
    LOGGER_INFO << "    (Large Buffer: " << (is_large ? "Yes" : "No") << ")";
    if (!is_large) {
      uint8_t small_len = (body_flag >> 1) & 0x7f;
      LOGGER_INFO << "    Small Length: " << (int)small_len;
      uint64_t small_ptr = src_base + 0x61;
      dump_reg_and_mem("Small Body (0x61(%rbx))", small_ptr);
    } else {
      uint64_t large_len = 0;
      if (safe_read_value<uint64_t>(src_base + 0x68, &large_len)) {
        LOGGER_INFO << "    Large Length (0x68(%rbx)): " << large_len;
      }
      uint64_t large_ptr = 0;
      if (safe_read_value<uint64_t>(src_base + 0x70, &large_ptr)) {
        dump_reg_and_mem("Large Buffer Ptr (0x70(%rbx))", large_ptr);
      }
    }
  }

  uint8_t name_bitmask = 0;
  if (safe_read_value<uint8_t>(src_base + 0x48, &name_bitmask)) {
    LOGGER_INFO << "  Name Bitmask (0x48(%rbx)): " << (int)name_bitmask;
  }

  uint8_t ext_bitmask = 0;
  if (safe_read_value<uint8_t>(src_base + 0x78, &ext_bitmask)) {
    LOGGER_INFO << "  Extension Bitmask (0x78(%rbx)): " << (int)ext_bitmask;
  }

  uint64_t name_ptr = 0;
  if (safe_read_value<uint64_t>(stack_base + 0x90, &name_ptr)) {
    dump_reg_and_mem("Sender Name (0x90(%rsp))", name_ptr);
  }

  uint64_t ext_str_ptr = 0;
  if (safe_read_value<uint64_t>(stack_base + 0x70, &ext_str_ptr)) {
    dump_reg_and_mem("Extension Buffer (0x70(%rsp))", ext_str_ptr);
  }

  uint64_t aux_str_ptr = 0;
  if (safe_read_value<uint64_t>(stack_base + 0x50, &aux_str_ptr)) {
    dump_reg_and_mem("Aux String/URL (0x50(%rsp))", aux_str_ptr);
  }
}

//=============================================================================
// HOOK CORE - Processes captured register state
//=============================================================================
static void wechat_hook_core(struct user_regs_struct *regs)
{
  LOGGER_INFO << "Hook core reached.";

  // General debug dump of other registers
  dump_reg_and_mem("rax", regs->rax);
  //dump_reg_and_mem("rbx", regs->rbx);
  dump_reg_and_mem("rcx", regs->rcx);
  dump_reg_and_mem("rdx", regs->rdx);
  dump_reg_and_mem("rsi", regs->rsi);
  dump_reg_and_mem("rdi", regs->rdi);
  dump_reg_and_mem("r8",  regs->r8);
  dump_reg_and_mem("r9",  regs->r9);
  dump_reg_and_mem("r10", regs->r10);
  dump_reg_and_mem("r11", regs->r11);
  dump_reg_and_mem("r12", regs->r12);
  dump_reg_and_mem("r13", regs->r13);
  dump_reg_and_mem("r14 (rbp)", regs->r14);
  dump_reg_and_mem("r15", regs->r15);

  // Dump Primary Message Objects
  dump_reg_and_mem("r14 (MsgObj)", regs->r12);
  dump_reg_and_mem("rbx (SrcBuf)", regs->rbx);
  // Dump structural analysis
  dump_message_info(regs);

  // dump the entire wechat stack frame (locals, saved regs, etc.)
  //dump_stack_frame(regs); // OK, but almost all are heap pointers
}

//=============================================================================
// HOOK RUN - Captures and restores register state around hook core
//=============================================================================
static void wechat_hook_run()
{
  struct user_regs_struct regs = {0};

  // Capture current register state
  // Note: r14/r15 slots receive values saved there by wechat_hook()
  //       which are rbp and rdi respectively (for hook analysis)
  asm volatile (
    "mov %%rbx, %0\n"
    "mov %%rcx, %1\n"
    "mov %%rdx, %2\n"
    "mov %%rsi, %3\n"
    "mov %%r15, %4\n"   // r15 contains rdi (saved in wechat_hook)
    "mov %%r14, %5\n"   // r14 contains rbp (saved in wechat_hook)
    "mov %%rsp, %6\n"
    "mov %%r8, %7\n"
    "mov %%r9, %8\n"
    "mov %%r10, %9\n"
    "mov %%r11, %10\n"
    "mov %%r12, %11\n"
    "mov %%r13, %12\n"
    "mov %%r14, %13\n"
    "mov %%r15, %14\n"
    : "=m"(regs.rbx), "=m"(regs.rcx), "=m"(regs.rdx),
      "=m"(regs.rsi), "=m"(regs.rdi), "=m"(regs.rbp), "=m"(regs.rsp),
      "=m"(regs.r8), "=m"(regs.r9), "=m"(regs.r10), "=m"(regs.r11),
      "=m"(regs.r12), "=m"(regs.r13), "=m"(regs.r14), "=m"(regs.r15)
    :
    : "memory"
    );

  // Call the hook core with captured registers
  wechat_hook_core(&regs);

  // Restore register state (except r14/r15 which are handled by wechat_hook)
  asm volatile (
    "mov %0, %%rbx\n"
    "mov %1, %%rcx\n"
    "mov %2, %%rdx\n"
    "mov %3, %%rsi\n"
    "mov %4, %%rdi\n"
    "mov %5, %%r8\n"
    "mov %6, %%r9\n"
    "mov %7, %%r10\n"
    "mov %8, %%r11\n"
    "mov %9, %%r12\n"
    "mov %10, %%r13\n"
    "mov %11, %%r14\n"
    "mov %12, %%r15\n"
    :
    : "m"(regs.rbx), "m"(regs.rcx), "m"(regs.rdx),
      "m"(regs.rsi), "m"(regs.rdi), "m"(regs.r8),
      "m"(regs.r9), "m"(regs.r10), "m"(regs.r11),
      "m"(regs.r12), "m"(regs.r13), "m"(regs.r14), "m"(regs.r15)
    : "memory", "cc",
      "rax","rbx","rcx","rdx","rsi","rdi",
      "r8","r9","r10","r11","r12","r13","r14","r15"
    );
}

//=============================================================================
// HOOK FUNCTION - Contains NOP sleds that get patched at runtime
//=============================================================================
void wechat_hook()
{
  // first_nop_cmd_addr
  //-------------------------------------------------------------------------
  // FIRST NOP SLED (16 bytes) - Hook entry point
  // WeChat's patched code jumps here (to first_nop_cmd_addr)
  //-------------------------------------------------------------------------
  asm("nop;\n"
      "nop;\n"
      "nop;\n"
      "nop;\n"
      "nop;\n"
      "nop;\n"
      "nop;\n"
      "nop;\n"
      "nop;\n"
      "nop;\n"
      "nop;\n"
      "nop;\n"
      "nop;\n"
      "nop;\n"
      "nop;\n"
      "nop;\n"
      //---------------------------------------------------------------------
      // CRITICAL: Save r14 and r15 before modifying them, as
      // The displaced instruction "mov (%r14),%eax" needs r14 intact!
      //---------------------------------------------------------------------
      "push %r12;\n"
      "push %r13;\n"
      "push %r14;\n"
      "push %r15;\n"
      // Prepare values for hook_core analysis
      // r14 -> r12 (which will be read as regs.14 in hook_core)
      // rbp -> r14 (will be read as regs.rbp in hook_core)
      // rdi -> r15 (will be read as regs.rdi in hook_core)
      "mov %r14,%r12;\n"
      "mov %rbp,%r14;\n"
      "mov %rdi,%r15;\n"
      "pushfq;\n"        // save flags, 8 bytes
      "sub $8, %rsp;\n"  // keep stack 16-byte aligned for call (if desired)
    );

  // Execute hook logic
  wechat_hook_run();

  asm("add $8, %rsp;\n"  // undo alignment adjustment (if used)
      "popfq;\n"         // restore flags before executing relocated je/call/cmpb
      //-------------------------------------------------------------------------
      // Restore r14/r15 to their original values before trampoline executes
      // This is essential because the displaced instruction "mov (%r14),%eax"
      // must read from the correct memory location
      //-------------------------------------------------------------------------
      "pop %r15;\n"
      "pop %r14;\n"
      "pop %r13;\n"
      "pop %r12;\n"

      // second_nop_cmd_addr
      //---------------------------------------------------------------------
      // SECOND NOP SLED (30 bytes) - Trampoline location
      // At runtime, this gets patched with:
      //   [0-14]  : Original instructions (15 bytes)
      //   [15-24] : movabs $return_addr, %rax
      //   [25-26] : jmp *%rax
      //---------------------------------------------------------------------
      //".align 16\n"
      "nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;\n"
      "nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;\n"
    );
}

