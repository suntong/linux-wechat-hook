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
    Save all registers (pushfq, push rax-r15)
          |
          v
    wechat_hook_run() -> wechat_hook_core()
          |
          v
    Restore all registers (pop r15-rax, popfq)
          |
          v
    second_nop_cmd_addr (TRAMPOLINE):
      - Execute: test %ebp,%ebp; setg %bl; lea 0x10(%rsp),%rdi; call ...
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
static inline void dump_message_struct(uint64_t r14, uint64_t rbx) {
  if (!is_valid_user_ptr(r14) || !is_valid_user_ptr(rbx)) return;

  LOGGER_INFO << "   --- New Message Handling Analysis ---";

  // Sender ID / Channel (0x4 offset from r14)
  uint64_t sender_id = 0;
  if (safe_read_value(r14 + 0x4, &sender_id)) {
    LOGGER_INFO << "   Sender ID (0x4): " << LogFormat::addr << sender_id;
  }

  // 2. Metadata: Types and Timestamp
  uint16_t t1, t2, t_low, t_high;
  if (safe_read_value(r14 + 0x1b, &t1)) LOGGER_INFO << "   Type A (0x1b): " << t1;
  if (safe_read_value(r14 + 0x27, &t2)) LOGGER_INFO << "   Type B (0x27): " << t2;
  if (safe_read_value(r14 + 0x35, &t_low) && safe_read_value(r14 + 0x37, &t_high)) {
    uint32_t timestamp = ((uint32_t)t_high << 16) | t_low;
    LOGGER_INFO << "   Timestamp: " << timestamp;
  }

  // Message Type (0x1b and 0x27)
  uint16_t type1, type2;
  if (safe_read_value(r14 + 0x1b, &type1)) LOGGER_INFO << "   Type A (r14+0x1b): " << type1;
  if (safe_read_value(r14 + 0x27, &type2)) LOGGER_INFO << "   Type B (r14+0x27): " << type2;

  // Body / Payload Logic from rbx
  uint8_t buf_flag = 0;
  if (safe_read_value(rbx + 0x60, &buf_flag)) {
    bool is_large = (buf_flag & 0x1);
    LOGGER_INFO << "   Buffer Flag (rbx+0x60): " << (int)buf_flag << (is_large ? " (LARGE)" : " (SMALL)");
    
    if (is_large) {
      uint64_t l_ptr, l_len;
      safe_read_value(rbx + 0x70, &l_ptr);
      safe_read_value(rbx + 0x68, &l_len);
      LOGGER_INFO << "   Large Payload: Ptr=" << LogFormat::addr << l_ptr << " Len=" << l_len;
      dump_reg_and_mem("Body Preview", l_ptr);
    } else {
      uint8_t s_len;
      safe_read_value(rbx + 0x61, &s_len);
      LOGGER_INFO << "   Small Payload Len: " << (int)s_len;
      dump_reg_and_mem("Body Preview", rbx + 0x61);
    }
  }
}

//=============================================================================
// HOOK CORE - Processes captured register state
//=============================================================================
static void wechat_hook_core(struct user_regs_struct *regs)
{
  LOGGER_INFO << "Hook core reached.";
  
  // Dump Primary Message Objects
  dump_reg_and_mem("r14 (MsgObj)", regs->r14);
  dump_reg_and_mem("rbx (SrcBuf)", regs->rbx);
  
  // Dump structural analysis
  dump_message_struct(regs->r14, regs->rbx);

  // General debug dump of other registers
  dump_reg_and_mem("rax", regs->rax);
  dump_reg_and_mem("rcx", regs->rcx);
  dump_reg_and_mem("rdx", regs->rdx);
  dump_reg_and_mem("rsi", regs->rsi);
  dump_reg_and_mem("rdi", regs->rdi);
  // dump_reg_and_mem("rbp", regs->rbp);
  // dump_reg_and_mem("rsp", regs->rsp);

  dump_reg_and_mem("r8",  regs->r8);
  dump_reg_and_mem("r9",  regs->r9);
  dump_reg_and_mem("r10", regs->r10);
  dump_reg_and_mem("r11", regs->r11);
  dump_reg_and_mem("r12", regs->r12);
  dump_reg_and_mem("r13", regs->r13);
  dump_reg_and_mem("r15", regs->r15);

  // dump the entire wechat stack frame (locals, saved regs, etc.)
  //dump_stack_frame(regs); // OK, but almost all are heap pointers
}

//=============================================================================
// HOOK RUN - Captures and restores register state around hook core
//=============================================================================
extern "C" void wechat_hook_run(uint64_t* stack_ptr)
{
  struct user_regs_struct regs = {0};

  // Extract saved registers from the stack layout defined in wechat_hook()
  // Layout (top-down): r15, r14, r13, r12, r11, r10, r9, r8, rbp, DummyRSP, rdi, rsi, rdx, rcx, rbx, rax, flags
  regs.r15 = stack_ptr[0];
  regs.r14 = stack_ptr[1];
  regs.r13 = stack_ptr[2];
  regs.r12 = stack_ptr[3];
  regs.r11 = stack_ptr[4];
  regs.r10 = stack_ptr[5];
  regs.r9  = stack_ptr[6];
  regs.r8  = stack_ptr[7];
  regs.rbp = stack_ptr[8];
  // stack_ptr[9] is the dummy RSP used for alignment
  regs.rdi = stack_ptr[10];
  regs.rsi = stack_ptr[11];
  regs.rdx = stack_ptr[12];
  regs.rcx = stack_ptr[13];
  regs.rbx = stack_ptr[14];
  regs.rax = stack_ptr[15];
  regs.eflags = stack_ptr[16];

  // Call the hook core with captured registers
  wechat_hook_core(&regs);
}

//=============================================================================
// HOOK FUNCTION - Contains NOP sleds that get patched at runtime
//=============================================================================
void wechat_hook()
{
  asm (
      ".align 16\n"
      // first_nop_cmd_addr
      //-------------------------------------------------------------------------
      // FIRST NOP SLED (16 bytes) - Hook entry point
      // WeChat's patched code jumps here (to first_nop_cmd_addr)
      //-------------------------------------------------------------------------
      "nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;\n"

      "pushfq;\n"
      // Save all GPRs. Note: We push one extra register (rbp twice) 
      // to ensure the stack is 16-byte aligned before calling wechat_hook_run.
      "push %rax; push %rbx; push %rcx; push %rdx;\n"
      "push %rsi; push %rdi; push %rbp; push %rbp;\n" 
      "push %r8;  push %r9;  push %r10; push %r11;\n"
      "push %r12; push %r13; push %r14; push %r15;\n"

      // Execute hook logic
      //"mov %rsp, %rdi;\n"
      //"call wechat_hook_run;\n"
  );

  // Execute hook logic
  wechat_hook_run();

  asm (
      "pop %r15;  pop %r14;  pop %r13;  pop %r12;\n"
      "pop %r11;  pop %r10;  pop %r9;   pop %r8;\n"
      "pop %rbp;  pop %rbp;  pop %rdi;  pop %rsi;\n"
      "pop %rdx;  pop %rcx;  pop %rbx;  pop %rax;\n"
      "popfq;\n"
      ".align 16\n"

      // second_nop_cmd_addr
      //---------------------------------------------------------------------
      // SECOND NOP SLED (30 bytes) - Trampoline location
      // At runtime, this gets patched with:
      //   [0-14]  : Original instructions (15 bytes)
      //   [15-24] : movabs $return_addr, %rax
      //   [25-26] : jmp *%rax
      //---------------------------------------------------------------------
      ".align 16\n"
      "nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;\n"
      "nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;nop;\n"
    );
}

