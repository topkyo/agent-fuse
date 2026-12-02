#include <errno.h>
#include <libproc.h>
#include <pwd.h>
#include <signal.h>
#include <spawn.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

extern char **environ;

int afuse_isatty_stdin(void) {
    return isatty(STDIN_FILENO);
}

int afuse_real_home_dir(char *buf, size_t len) {
    if (!buf || len == 0) {
        return EINVAL;
    }
    uid_t uid = getuid();
    struct passwd pwd;
    struct passwd *res = NULL;
    size_t pw_len = 4096;
    char *pw_buf = (char *)malloc(pw_len);
    if (!pw_buf) {
        return ENOMEM;
    }
    int rc = 0;
    for (int i = 0; i < 4; i++) {
        rc = getpwuid_r(uid, &pwd, pw_buf, pw_len, &res);
        if (rc != ERANGE) {
            break;
        }
        pw_len *= 2;
        char *grown = (char *)realloc(pw_buf, pw_len);
        if (!grown) {
            free(pw_buf);
            return ENOMEM;
        }
        pw_buf = grown;
    }
    if (rc != 0 || !res || !res->pw_dir || res->pw_dir[0] == '\0') {
        free(pw_buf);
        return rc != 0 ? rc : ENOENT;
    }
    size_t dlen = strlen(res->pw_dir);
    if (dlen + 1 > len) {
        free(pw_buf);
        return ERANGE;
    }
    memcpy(buf, res->pw_dir, dlen + 1);
    free(pw_buf);
    return 0;
}

static char **afuse_build_guarded_env(void) {
    size_t count = 0;
    if (environ) {
        while (environ[count] != NULL) {
            count++;
        }
    }
    char **envp = (char **)calloc(count + 2, sizeof(char *));
    if (!envp) {
        return NULL;
    }
    size_t out_idx = 0;
    for (size_t i = 0; i < count; i++) {
        if (strncmp(environ[i], "AFUSE_GUARDED=", 14) == 0) {
            continue;
        }
        envp[out_idx++] = environ[i];
    }
    envp[out_idx++] = (char *)"AFUSE_GUARDED=1";
    envp[out_idx] = NULL;
    return envp;
}

int afuse_spawn_in_new_pgroup(const char *const argv[], const char *cwd, int *out_pid) {
    if (!argv || !argv[0] || !out_pid) {
        return EINVAL;
    }
    char **envp = afuse_build_guarded_env();
    if (!envp) {
        return ENOMEM;
    }
    posix_spawnattr_t attr;
    int rc = posix_spawnattr_init(&attr);
    if (rc != 0) {
        free(envp);
        return rc;
    }
    rc = posix_spawnattr_setflags(&attr, POSIX_SPAWN_SETPGROUP);
    if (rc == 0) {
        rc = posix_spawnattr_setpgroup(&attr, 0);
    }
    posix_spawn_file_actions_t actions;
    int has_actions = 0;
    if (rc == 0 && cwd != NULL && cwd[0] != '\0') {
        rc = posix_spawn_file_actions_init(&actions);
        if (rc == 0) {
            has_actions = 1;
            rc = posix_spawn_file_actions_addchdir_np(&actions, cwd);
        }
    }
    pid_t pid = 0;
    if (rc == 0) {
        rc = posix_spawnp(
            &pid,
            argv[0],
            has_actions ? &actions : NULL,
            &attr,
            (char *const *)argv,
            envp
        );
    }
    if (has_actions) {
        posix_spawn_file_actions_destroy(&actions);
    }
    posix_spawnattr_destroy(&attr);
    free(envp);
    if (rc != 0) {
        return rc;
    }
    *out_pid = (int)pid;
    return 0;
}

int afuse_try_wait_pid(int pid, int *out_exited, int *out_code) {
    if (pid <= 0 || !out_exited || !out_code) {
        return EINVAL;
    }
    int status = 0;
    pid_t rc;
    do {
        rc = waitpid((pid_t)pid, &status, WNOHANG);
    } while (rc < 0 && errno == EINTR);
    if (rc == 0) {
        *out_exited = 0;
        *out_code = 0;
        return 0;
    }
    if (rc < 0) {
        return errno ? errno : -1;
    }
    *out_exited = 1;
    if (WIFEXITED(status)) {
        *out_code = WEXITSTATUS(status);
    } else if (WIFSIGNALED(status)) {
        *out_code = 128 + WTERMSIG(status);
    } else {
        *out_code = 1;
    }
    return 0;
}

int afuse_can_write(const char *path) {
    if (!path) {
        return EINVAL;
    }
    if (access(path, W_OK) != 0) {
        return errno ? errno : EACCES;
    }
    return 0;
}

int afuse_can_read_write(const char *path) {
    if (!path) {
        return EINVAL;
    }
    if (access(path, R_OK | W_OK) != 0) {
        return errno ? errno : EACCES;
    }
    return 0;
}

unsigned int afuse_current_euid(void) {
    return (unsigned int)geteuid();
}

int afuse_pgid_disk_bytes_written(int pgid, uint64_t *out_bytes) {
    if (pgid <= 1 || !out_bytes) {
        return EINVAL;
    }
    *out_bytes = 0;
    pid_t pids[256];
    int bytes = proc_listpgrppids((pid_t)pgid, pids, (int)sizeof(pids));
    if (bytes <= 0) {
        return 0;
    }
    int count = bytes / (int)sizeof(pid_t);
    uint64_t total = 0;
    for (int i = 0; i < count; i++) {
        if (pids[i] <= 0) {
            continue;
        }
        struct rusage_info_v4 ri;
        memset(&ri, 0, sizeof(ri));
        if (proc_pid_rusage(pids[i], RUSAGE_INFO_V4, (rusage_info_t *)&ri) == 0) {
            uint64_t w = ri.ri_diskio_byteswritten;
            if (UINT64_MAX - total < w) {
                total = UINT64_MAX;
            } else {
                total += w;
            }
        }
    }
    *out_bytes = total;
    return 0;
}

int afuse_pgid_alive(int pgid) {
    if (pgid <= 1) {
        return 0;
    }
    if (kill(-(pid_t)pgid, 0) == 0) {
        return 1;
    }
    return errno == EPERM ? 1 : 0;
}

void afuse_freeze_kill_reap_pgid(int pgid) {
    if (pgid <= 1) {
        return;
    }
    (void)kill(-(pid_t)pgid, SIGSTOP);
    (void)kill(-(pid_t)pgid, SIGKILL);
    int status = 0;
    for (;;) {
        pid_t w = waitpid(-(pid_t)pgid, &status, 0);
        if (w > 0) {
            continue;
        }
        if (w < 0 && errno == EINTR) {
            continue;
        }
        break;
    }
    for (int i = 0; i < 40 && kill(-(pid_t)pgid, SIGKILL) == 0; i++) {
        usleep(1000);
    }
}
