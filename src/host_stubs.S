/* Original System V AMD64 glue, PPSA16064 01.100.100 only.
 * Standalone link address 0x0828e800. Targets are GAME addresses, not payload
 * symbols. The planner guards this entire 6144-byte executable cave.
 */
.intel_syntax noprefix
.section .text
.global mcd_host_stubs
/* LLVM's Intel parser does not accept absolute .set symbols as branch
 * operands. Emit PC-relative relocations explicitly; the fixed-address raw
 * link resolves these without a scratch register or altered ABI. */
.macro game_call target
    .byte 0xe8
    .long \target - . - 4
.endm
.macro game_jump target
    .byte 0xe9
    .long \target - . - 4
.endm
mcd_host_stubs:
.set g_sps, 0x0af13800
.set init_state, 0x0af13808
.set init_instance, 0x0af13810
.set real_service_init, 0x04e9de80
.set find_character, 0x04e93910
.set is_client_world, 0x03e62840
.set is_menu_world, 0x03e626d0
.set force_save, 0x04ebcba0
.set real_client_save, 0x04eb0720
.set controller_index, 0x0378ef60
.set object_game_instance, 0x03a25610
.set get_save_subsystem, 0x04eba3d0
.set character_id, 0x02bc8bf0
.set login_continue, 0x04ebdec6
.set logout_continue, 0x04ebe5a6
.set prelogout_continue, 0x04ebe3a6
.set real_engine_tick, 0x032f7df0
.set create_subsystem, 0x03a27b30
.set controller_iterator, 0x03af5fb0
.set resolve_weak_object, 0x008c9090
.set attacker_owner, 0x055bf630
.set add_checkpoint, 0x05124a80
.set object_world, 0x02e67be0
.set item_actor_class, 0x054cc1b0
.set set_hidden_in_game, 0x03185de0
.set admission_kind, 0x0af13d38
.set controller_local_player, 0x0377da50
.set excluded_local_player, 0x04483400
.set state_controller, 0x037adcf0
.set state_player_controller, 0x037ac2d0

/* +0x000: capture the service after its genuine Initialize completes. */
service_init:
    push rbx
    mov rbx, rdi
    game_call real_service_init
    mov rdx, qword ptr [rbx + 0x30]
    mov qword ptr [g_sps], rdx
    pop rbx
    ret

.org 0x40
/* These are branches from the native control frame, not function entries.
 * RSP is already call-aligned. Skip the original empty-error accept path,
 * then resume its delegate/URL cleanup without touching uninitialized temps. */
null_login_mode:
    lea rdi, [rbp - 0x300]
    call mcd_host_async_denied
    game_jump 0x03af95e1
.org 0x60
null_split_mode:
    lea rdi, [rbp - 0x300]
    call mcd_host_async_denied
    game_jump 0x03af9725

.org 0x80
/* Level-up and threat messages reach a player only on a dedicated server. The
 * game asks for any actor (RDI) and checks for a pawn only afterwards, so check
 * it here first. Answer true for the pawn of a remote guest. */
actor_message_remote:
    push r15
    mov r15, rdi
    test rdi, rdi
    jz .Lactor_no
    game_call 0x036c7f50
    mov rcx, qword ptr [r15 + 0x10]
    movsxd rdx, dword ptr [rax + 0x38]
    cmp edx, dword ptr [rcx + 0x38]
    jg .Lactor_no
    mov rcx, qword ptr [rcx + 0x30]
    add rax, 0x30
    cmp qword ptr [rcx + rdx * 8], rax
    jne .Lactor_no
    call item_message_remote
    pop r15
    ret
.Lactor_no:
    xor eax, eax
    pop r15
    ret

.org 0x100
/* Only ONLINE heroes on authority go through server persistence. The new
 * client's real SaveCharacter is not the old image's thin save wrapper.
 * Its +0x118 client interface and +0x120 menu map must remain unchanged. */
save_character:
    push rbx
    push r12
    push r13
    mov rbx, rdi
    mov r12, rsi
    lea rdi, [rbx + 0x48]
    game_call find_character
    test rax, rax
    jz save_original
    cmp byte ptr [rax + 0x48], 1
    jne save_original
    cmp qword ptr [g_sps], 0
    je save_original
    mov rdi, rbx
    mov rax, qword ptr [rbx]
    call qword ptr [rax + 0x188]
    test rax, rax
    jz save_original
    mov r13, rax
    mov rdi, rax
    game_call is_menu_world
    test al, al
    jnz save_original
    mov rdi, r13
    game_call is_client_world
    test al, al
    jnz save_original
    mov rdi, rbx
    mov rsi, r12
    xor edx, edx
    pop r13
    pop r12
    pop rbx
    game_jump force_save
save_original:
    mov rdi, rbx
    mov rsi, r12
    pop r13
    pop r12
    pop rbx
    game_jump real_client_save

/* Both callbacks preserve all three event arguments. An offline local hero
 * belongs to the client save path and must not be reloaded from the backend. */
.macro login_filter label, continuation
\label:
    push rbx
    push r12
    push r13
    mov rbx, rdi
    mov r12, rsi
    mov r13, rdx
    cmp qword ptr [g_sps], 0
    je .Lskip\@
    call local_offline
    test al, al
    jnz .Lskip\@
    mov rdi, rbx
    mov rsi, r12
    mov rdx, r13
    pop r13
    pop r12
    pop rbx
    push rbp
    mov rbp, rsp
    push r15
    game_jump \continuation
.Lskip\@:
    pop r13
    pop r12
    pop rbx
    ret
.endm

.org 0x180
/* Only the party leader lights a checkpoint, and the game stores it for that player alone, so
 * "reset to checkpoint" sent guests to where they joined. Store it for every player.
 * RDI = CheckpointInfo, ESI = the leader's player id, RDX = the place. */
checkpoint_for_all:
    push rbx
    push r12
    push r13
    push r14
    push r15
    mov rbx, rdi
    mov r15, rdx
    game_call add_checkpoint
    mov rdi, rbx
    game_call object_world
    test rax, rax
    jz .Lcheckpoint_done
    mov rax, qword ptr [rax + 0x1b0]
    test rax, rax
    jz .Lcheckpoint_done
    mov r12, qword ptr [rax + 0x2c0]
    movsxd r13, dword ptr [rax + 0x2c8]
    xor r14d, r14d
.Lcheckpoint_next:
    cmp r14, r13
    jge .Lcheckpoint_done
    mov rax, qword ptr [r12 + r14*8]
    inc r14
    test rax, rax
    jz .Lcheckpoint_next
    mov esi, dword ptr [rax + 0x2ac]
    mov rdi, rbx
    mov rdx, r15
    game_call add_checkpoint
    jmp .Lcheckpoint_next
.Lcheckpoint_done:
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

.org 0x200
login_filter on_login, login_continue

/* Never sweep an unidentified network owner. These two void methods retain
 * every local-index and valid-network-owner operation unchanged. */
.macro key_remove_filter label, continuation
\label:
    push rbx
    push r12
    push r13
    mov rbx, rdi
    mov r12, rsi
    mov rdi, rsi
    call mcd_host_bulk_key_allowed
    test al, al
    jz .Lkey_denied\@
    mov rdi, rbx
    mov rsi, r12
    pop r13
    pop r12
    pop rbx
    push rbp
    mov rbp, rsp
    push r15
    game_jump \continuation
.Lkey_denied\@:
    pop r13
    pop r12
    pop rbx
    xor eax, eax
    ret
.endm
.org 0x280
key_remove_filter remove_owner, 0x04e952d6
.org 0x300
key_remove_filter remove_client_owner, 0x04eb30b6

.org 0x340
/* A dedicated server sends a damage number to the player who did the damage; everybody else
 * shows it only on the own screen. RDI = attacker. True for a remote guest, and for what fights
 * for one. The guest's own console asks too, and must get "no" to show what it received. */
damage_number_remote:
    push r14
    mov r14, rdi
    call actor_message_remote
    test al, al
    jnz .Ldamage_done
    mov rdi, r14
    game_call attacker_owner
    test rax, rax
    jz .Ldamage_done
    mov rdi, rax
    game_call resolve_weak_object
    mov rdi, rax
    call actor_message_remote
.Ldamage_done:
    pop r14
    ret

.org 0x390
/* Loot belongs to one hero, but the host's world holds the loot of everybody and drew it all.
 * A dedicated server skips the picture of an item; answer true here for the loot of a hero who
 * plays on another console. Every hero on this console (couch co-op) keeps the picture.
 * RDI = an actor. */
guest_item:
    push rbx
    mov rbx, rdi
    test rdi, rdi
    jz .Lguest_item_no
    game_call item_actor_class
    mov rcx, qword ptr [rbx + 0x10]
    movsxd rdx, dword ptr [rax + 0x38]
    cmp edx, dword ptr [rcx + 0x38]
    jg .Lguest_item_no
    mov rcx, qword ptr [rcx + 0x30]
    add rax, 0x30
    cmp qword ptr [rcx + rdx * 8], rax
    jne .Lguest_item_no
    mov rdi, qword ptr [rbx + 0x158]
    call actor_message_remote
    pop rbx
    ret
.Lguest_item_no:
    xor eax, eax
    pop rbx
    ret

.org 0x400
/* Keep every local menu hero on Logout; only remote keys may be removed. */
on_logout:
    push rbx
    push r12
    push r13
    mov rbx, rdi
    mov r12, rsi
    mov r13, rdx
    cmp qword ptr [g_sps], 0
    je logout_skip
    test rdx, rdx
    jz logout_original
    mov rdi, qword ptr [rdx]
    test rdi, rdi
    jz logout_original
    game_call controller_index
    cmp eax, -1
    je logout_original
logout_skip:
    pop r13
    pop r12
    pop rbx
    ret
logout_original:
    mov rdi, rbx
    mov rsi, r12
    mov rdx, r13
    pop r13
    pop r12
    pop rbx
    push rbp
    mov rbp, rsp
    push r15
    game_jump logout_continue

.org 0x480
login_context:
    mov r11d, 0
    jmp admission_context
.org 0x490
split_context:
    mov r11d, 1
    jmp admission_context
.org 0x4a0
/* Check live virtuals for every game-mode family before dispatch. Nested
 * calls restore the outer context; outside-call/initial context is -1. */
admission_context:
    push rbx
    mov ebx, dword ptr [admission_kind]
    cmp qword ptr [rax + 0x868], 0x05fbf150
    jne async_denied
    cmp qword ptr [rax + 0x870], 0x0332c370
    jne async_denied
    mov dword ptr [admission_kind], r11d
    call qword ptr [rax + 0x870]
    jmp async_done
async_denied:
    mov rdi, r8
    call mcd_host_async_denied
async_done:
    mov dword ptr [admission_kind], ebx
    pop rbx
    ret
.org 0x500
/* Native Logout's [rbp-0x70] is its copied PlayerState+0x378 character id.
 * Keep native tracking cleanup and key destruction, replace only key sweeping. */
remove_character:
    lea rsi, [rbp - 0x70]
    jmp mcd_host_logout_game

.org 0x510
/* The original Tick consumes rdi/xmm0/esi before our work. Five saved GPRs
 * and 32 stack bytes maintain 16-byte call alignment. No payload-thread UE
 * calls: createSubsystem returns existing instances and restores collection
 * +0xb8 itself, including dependency initialization. */
engine_tick:
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp, 32
    mov rbx, rdi
    game_call real_engine_tick
    mov r12, qword ptr [rbx + 0x1248]
    test r12, r12
    jz tick_end
    cmp qword ptr [init_instance], r12
    je tick_same_instance
    mov qword ptr [init_instance], r12
    mov dword ptr [init_state], 0
    mov qword ptr [g_sps], 0
 tick_same_instance:
    cmp dword ptr [init_state], 0
    jne tick_end
    cmp qword ptr [0x0adc4aa0], 0
    je tick_end
    cmp qword ptr [0x0ae191f8], 0
    je tick_end
    cmp qword ptr [0x0ae197e0], 0
    je tick_end
    lea r13, [r12 + 0x100]
    cmp byte ptr [r13 + 0xb8], 0
    jne tick_end
    mov dword ptr [init_state], 1
    mov rdi, r13
    mov rsi, qword ptr [0x0adc4aa0]
    game_call create_subsystem
    test rax, rax
    jz tick_failed
    mov rdi, r13
    mov rsi, qword ptr [0x0ae191f8]
    game_call create_subsystem
    test rax, rax
    jz tick_failed
    mov rax, qword ptr [rax + 0x30]
    test rax, rax
    jz tick_failed
    mov qword ptr [g_sps], rax
    mov rdi, r13
    mov rsi, qword ptr [0x0ae197e0]
    game_call create_subsystem
    test rax, rax
    jz tick_failed
    mov dword ptr [init_state], 2
    /* A patch installed in an existing game missed its Login broadcasts.
     * Replay current authority controllers once, after all dependencies exist.
     * Ordinary future Login events still take the original delegate path. */
    mov rdi, rax
    mov rsi, qword ptr [r12 + 0x30]
    test rsi, rsi
    jz tick_end
    mov rsi, qword ptr [rsi + 0x2c0]
    test rsi, rsi
    jz tick_end
    call replay_login
    jmp tick_end
 tick_failed:
    mov dword ptr [init_state], 3
    mov qword ptr [g_sps], 0
 tick_end:
    cmp dword ptr [init_state], 2
    jne tick_done
    mov rdi, r12
    call mcd_host_quest_sync
 tick_done:
    add rsp, 32
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

.org 0x680
/* PreLogin(this, Options, Address, UniqueNetIdRepl, Error).
 * Reject before original admission can kick an existing matching net id.
 * Native PreLoginAsync still consumes the error and closes the connection. */
prelogin:
    push rbx
    push r12
    push r13
    push r14
    push r15
    mov rbx, rdi
    mov r12, rsi
    mov r13, rdx
    mov r14, rcx
    mov r15, r8
    call mcd_host_admission_game
    test al, al
    jz admission_denied
    mov rdi, rbx
    mov rsi, r12
    mov rdx, r13
    mov rcx, r14
    mov r8, r15
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    push rbp
    mov rbp, rsp
    push r15
    game_jump 0x05fbf156
admission_denied:
    mov rdi, r15
    lea rsi, [rip + admission_error]
    game_call 0x004630b0
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret
/* Game text is execute-only: constants must be linked into game data. */
.section .rodata
.balign 2
.global mcd_host_admission_error
mcd_host_admission_error:
admission_error:
    .short 'M','C','D',':',' ','a','d','m','i','s','s','i','o','n',' ','d','e','n','i','e','d',0
.section .text

.org 0x6e0
/* Calls 0x525df38 and 0x525eac5: the drop effect and the glow of an item. RDI = effect manager,
 * RSI = the item. For the loot of a guest, as above, skip them and hide what is attached: a server
 * makes the model too. This flag of a component stays on this console and does not touch pickup. */
guest_item_effect:
    push rdi
    push rsi
    push rdx
    push rcx
    push r8
    push r9
    sub rsp, 8
    mov rdi, rsi
    call guest_item
    test al, al
    jnz .Leffect_skip
    add rsp, 8
    pop r9
    pop r8
    pop rcx
    pop rdx
    pop rsi
    pop rdi
    mov rax, qword ptr [rdi]
    jmp qword ptr [rax + 0x308]
.Leffect_skip:
    mov rdi, qword ptr [rsp + 0x28]
    mov rdi, qword ptr [rdi + 0x1b8]
    test rdi, rdi
    jz .Leffect_done
    mov esi, 1
    mov edx, 2
    game_call set_hidden_in_game
.Leffect_done:
    add rsp, 0x38
    ret

.org 0x780
/* Player-key constructor: remote controllers lack a ULocalPlayer. Return
 * true for them so the existing net-id variant is used, not local index -1.
 * The old helper was compiled to false even on a listen server. */
remote_controller:
    sub rsp, 8
    game_call controller_index
    cmp eax, -1
    sete al
    add rsp, 8
    ret

.org 0x7c0
/* The client login listener 0x50e4120 reads LocalPlayer+0x100 for every new
 * controller. A remote guest has none on a listen host: answer "excluded" so
 * the listener skips it. Local players keep the original check. */
login_listener_excluded:
    push rbx
    mov rbx, rdi
    game_call controller_local_player
    mov rdi, rbx
    pop rbx
    test rax, rax
    jz .Lno_local_player
    game_jump excluded_local_player
.Lno_local_player:
    mov eax, 1
    ret

.org 0x7e0
/* 0x4709570 announces another player's pawn only if its PlayerState has no
 * controller. A host owns the controllers of guests: answer null for those so
 * they are announced too. Local players and AI controllers stay excluded. */
announce_excluded:
    push rbx
    mov rbx, rdi
    game_call state_controller
    test rax, rax
    jz .Lannounce_done
    mov rdi, rbx
    game_call state_player_controller
    test rax, rax
    jz .Lannounce_ai
    mov rdi, rax
    game_call controller_local_player
    pop rbx
    ret
.Lannounce_ai:
    mov eax, 1
.Lannounce_done:
    pop rbx
    ret

.org 0x820
/* Branch inside 0x47036a0 (HUD id of a widget's owner pawn), R15 = its player
 * controller. Without a LocalPlayer use the PlayerState id, as clients do. */
widget_owner_id:
    mov rdi, r15
    game_call controller_local_player
    test rax, rax
    jz .Lwidget_remote
    game_jump 0x0470375a
.Lwidget_remote:
    game_jump 0x0470373c

.org 0x840
/* The quest manager fills the quest and task lists for guests only on a
 * dedicated server, which retail code never is. Without them a guest's quest
 * manager never becomes ready and its conversations never open. Answer for
 * the world that owns the quests; a guest must not fill its received lists. */
quest_lists_needed:
    sub rsp, 8
    game_call is_client_world
    xor al, 1
    add rsp, 8
    ret

.org 0x858
/* Our own level: add it to the stats batch (0x5e57520) like every other stat,
 * then let the level-up banner register for it (0x5e57ac0, one more argument on the stack). */
own_level:
    push rdi
    push rsi
    push rdx
    push rcx
    push r8
    push r9
    push rax
    game_call 0x05e57520
    pop rax
    pop r9
    pop r8
    pop rcx
    pop rdx
    pop rsi
    pop rdi
    game_jump 0x05e57ac0

.org 0x880
/* bool local_offline(subsystem, unused, PlayerController**). Character id is
 * PlayerState+0x378 in this build, proven by all three server callbacks. */
local_offline:
    push rbx
    push r12
    push r13
    mov rbx, rdi
    mov r13, rdx
    test rdx, rdx
    jz local_not_offline
    mov rdi, qword ptr [rdx]
    test rdi, rdi
    jz local_not_offline
    game_call controller_index
    cmp eax, -1
    je local_not_offline
    mov rdi, rbx
    game_call object_game_instance
    test rax, rax
    jz local_not_offline
    mov rdi, rax
    game_call get_save_subsystem
    test rax, rax
    jz local_not_offline
    mov r12, qword ptr [rax + 0x30]
    test r12, r12
    jz local_not_offline
    mov rax, qword ptr [r13]
    mov rdi, qword ptr [rax + 0x2b0]
    test rdi, rdi
    jz local_not_offline
    game_call character_id
    mov rsi, rax
    lea rdi, [r12 + 0x48]
    game_call find_character
    test rax, rax
    jz local_not_offline
    cmp byte ptr [rax + 0x48], 0
    sete al
    jmp local_offline_end
local_not_offline:
    xor eax, eax
local_offline_end:
    pop r13
    pop r12
    pop rbx
    ret

.org 0x900
login_filter on_prelogout, prelogout_continue

.balign 16
/* Existing weak-controller TArray enumeration is the exact ABI used by
 * 0x4ebb810: iterator returns array in RAX, index in EDX. No controller is
 * retained beyond this synchronous replay on the game thread. */
replay_login:
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp, 16
    mov rbx, rdi
    mov r12, rsi
    mov rdi, rsi
    game_call is_client_world
    test al, al
    jnz replay_end
    mov rdi, r12
    game_call is_menu_world
    test al, al
    jnz replay_end
    mov rdi, r12
    game_call controller_iterator
    mov r14, rax
    mov r15d, edx
replay_next:
    test r15d, r15d
    js replay_end
    cmp r15d, dword ptr [r14 + 8]
    jge replay_end
    mov rdi, qword ptr [r14]
    movsxd rax, r15d
    lea rdi, [rdi + rax * 8]
    game_call resolve_weak_object
    test rax, rax
    jz replay_advance
    test dword ptr [rax + 8], 0x40000000
    jnz replay_advance
    mov r13, rax
    cmp qword ptr [rax + 0x2b0], 0
    je replay_advance
    game_call 0x0470af20
    mov rsi, rax
    lea rdi, [r13 + 0x2b0]
    game_call 0x007e3080
    test al, al
    jz replay_advance
    mov rdi, qword ptr [r13 + 0x2b0]
    game_call character_id
    cmp dword ptr [rax + 8], 1
    jle replay_advance
    mov qword ptr [rsp], r13
    mov rdi, rbx
    xor esi, esi
    mov rdx, rsp
    call on_login
replay_advance:
    inc r15d
    jmp replay_next
replay_end:
    add rsp, 16
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

.org 0xa20
/* "Item enchanted" and "item purchased" go to the acting player's controller
 * only on a dedicated server; otherwise only the host's own world hears them.
 * R15 = the player's pawn. Answer true for a remote guest; a local player
 * already gets the message from the world. Ask for the owner of the pawn: its
 * controller (+0x2d8) has no owner itself. */
item_message_remote:
    sub rsp, 8
    mov rdi, r15
    game_call state_player_controller
    test rax, rax
    jz .Litem_no
    mov rdi, rax
    game_call controller_local_player
    test rax, rax
    sete al
    add rsp, 8
    ret
.Litem_no:
    xor eax, eax
    add rsp, 8
    ret
