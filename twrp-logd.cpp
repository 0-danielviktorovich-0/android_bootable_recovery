/*
 * twrp-logd.cpp — embedded persistent logging for TWRP recovery.
 *
 * Owner requirement (Svarog 2026-12-04): recovery must log to persistent
 * storage the way the kernel logs — built into the recovery code itself,
 * not via ramdisk scripts. A background thread tails /tmp/recovery.log
 * (where twrp.cpp main() redirects stdout/stderr) and appends the delta to
 * the first persistent destination that becomes available:
 *   /external_sd/svarog-logs/  (removable SD, pull-and-carry)
 *   /metadata/svarog-logs/     (unencrypted ext4, survives reboot AND
 *                               data-decryption failure)
 *   /cache/svarog-logs/        (legacy fallback)
 *
 * Design notes:
 *  - Destinations are polled; /metadata typically mounts later in the
 *    boot flow, so the thread re-checks every tick and switches over,
 *    carrying the full buffer along.
 *  - The tail offset is in-memory only: on a fresh recovery start the
 *    whole previous run's log (if /tmp persisted it — it does not) is
 *    irrelevant; each run appends to a per-boot file plus a "latest".
 *  - All I/O failures are swallowed: logging must never crash recovery.
 */

#include <pthread.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <fcntl.h>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>
#include <sys/klog.h>

static const char *TMP_LOG = "/tmp/recovery.log";
static const char *DEST_SUBDIR = "svarog-logs";
static const char *BASENAMES[] = { "recovery-embedded.log", "recovery-latest.log" };

static bool ensure_dir(const std::string &path) {
	struct stat st;
	if (stat(path.c_str(), &st) == 0)
		return S_ISDIR(st.st_mode);
	std::string parent = path;
	size_t pos = parent.rfind('/');
	if (pos != std::string::npos) {
		parent = parent.substr(0, pos);
		if (!parent.empty())
			ensure_dir(parent);
	}
	return mkdir(path.c_str(), 0755) == 0 || errno == EEXIST;
}

static bool dir_writable(const std::string &dir) {
	std::string probe = dir + "/.twlp";
	int fd = open(probe.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0644);
	if (fd < 0)
		return false;
	close(fd);
	unlink(probe.c_str());
	return true;
}

static void *logd_thread(void *) {
	off_t offset = 0;
	std::string active_dest;
	std::string buf; // whole-run log kept in memory until a dest appears

	// Svarog v12: kernel-ring delta — klogctl(SYSLOG_ACTION_READ_ALL) with a
	// consumed-offset, appended as "K: <line>" so USB/controller/charger
	// events land in the same persistent channel as everything else.
	// (Owner: logging must show ANY tiny thing that happens in recovery.)
	std::vector<char> kbuf(1 << 16);
	size_t kconsumed = 0;
	auto pump_kernel = [&]() {
		long n = klogctl(KLOG_READ_ALL, kbuf.data(), (int)kbuf.size() - 1);
		if (n <= 0)
			return;
		// klogctl returns the WHOLE remaining buffer each call; emit only what
		// we have not seen yet (ring-buffer wrap resets kconsumed).
		if ((size_t)n < kconsumed)
			kconsumed = 0;
		if ((size_t)n <= kconsumed)
			return;
		kbuf[(size_t)n] = '\0';
		char *start = kbuf.data() + kconsumed;
		// keep line boundaries sane
		char *nl = std::strrchr(start, '\n');
		size_t take = (nl && nl + 1 > start) ? (size_t)(nl + 1 - start) : (size_t)n - kconsumed;
		if (take == 0) {
			kconsumed = (size_t)n;
			return;
		}
		std::string chunk(start, take);
		// prefix each line with "K: "
		std::string prefixed;
		size_t pos = 0;
		while (pos < chunk.size()) {
			size_t eol = chunk.find('\n', pos);
			if (eol == std::string::npos)
				eol = chunk.size();
			prefixed += "K: ";
			prefixed.append(chunk, pos, eol - pos);
			prefixed += '\n';
			pos = eol + 1;
		}
		buf.append(prefixed);
		kconsumed = kconsumed + take;
	};

	while (true) {
		// 1) ingest new bytes from the tmp log
		int fd = open(TMP_LOG, O_RDONLY);
		if (fd >= 0) {
			struct stat st;
			if (fstat(fd, &st) == 0 && st.st_size > offset) {
				if (lseek(fd, offset, SEEK_SET) == (off_t)offset) {
					char chunk[8192];
					ssize_t n;
					while ((n = read(fd, chunk, sizeof(chunk))) > 0)
						buf.append(chunk, (size_t)n);
					offset = st.st_size;
				}
			} else if (fstat(fd, &st) == 0 && st.st_size < offset) {
				offset = 0; // log was truncated/recreated
				buf.clear();
			}
			close(fd);
		}

		// 1b) ingest USB world-state samples (begonia-usb-kick v12 sampler)
		{
			static const char *STATE_LOG = "/tmp/state.log";
			static off_t soff = 0;
			int sfd = open(STATE_LOG, O_RDONLY);
			if (sfd >= 0) {
				struct stat st;
				if (fstat(sfd, &st) == 0 && st.st_size > soff) {
					if (lseek(sfd, soff, SEEK_SET) == (off_t)soff) {
						char chunk[4096];
						ssize_t n;
						std::string sbuf;
						while ((n = read(sfd, chunk, sizeof(chunk))) > 0)
							sbuf.append(chunk, (size_t)n);
						// prefix "S: " per line
						std::string prefixed;
						size_t pos = 0;
						while (pos < sbuf.size()) {
							size_t eol = sbuf.find('\n', pos);
							if (eol == std::string::npos)
								eol = sbuf.size();
							prefixed += "S: ";
							prefixed.append(sbuf, pos, eol - pos);
							prefixed += '\n';
							pos = eol + 1;
						}
						buf.append(prefixed);
						soff = st.st_size;
					}
				} else if (fstat(sfd, &st) == 0 && st.st_size < soff) {
					soff = 0;
				}
				close(sfd);
			}
		}

		// 1c) kernel ring delta
		pump_kernel();

		// 2) pick destination (first persistent one that is writable)
		static const char *roots[] = { "/external_sd", "/metadata", "/cache" };
		for (const char *root : roots) {
			std::string dir = std::string(root) + "/" + DEST_SUBDIR;
			if (!dir_writable(dir))
				continue;
			if (dir != active_dest) {
				if (!ensure_dir(dir)) {
					continue;
				}
				bool carry = !buf.empty();
				if (carry) {
					for (const char *bn : BASENAMES) {
						std::string p = dir + "/" + bn;
						int w = open(p.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0644);
						if (w >= 0) {
							if (!buf.empty())
								(void)!write(w, buf.data(), buf.size());
							close(w);
						}
					}
					carry = false;
				}
				active_dest = dir;
				printf("svarog-logd: destination set: %s\n", dir.c_str());
			}
			break;
		}

		// 3) flush delta to destination
		if (!active_dest.empty() && !buf.empty()) {
			for (const char *bn : BASENAMES) {
				std::string p = active_dest + "/" + bn;
				int w = open(p.c_str(), O_WRONLY | O_CREAT | O_APPEND, 0644);
				if (w >= 0) {
					(void)!write(w, buf.data(), buf.size());
					close(w);
				}
			}
			buf.clear();
		}

		usleep(1000 * 1000); // 1s tick
	}
	return nullptr;
}

// Called from twrp.cpp main() right after the freopen of TMP_LOG_FILE.
void start_persistent_logging() {
	pthread_t tid;
	int rc = pthread_create(&tid, nullptr, logd_thread, nullptr);
	// Svarog: startup marker must be visible in recovery.log for remote diagnosis.
	printf("svarog-logd: thread create rc=%d\n", rc);
	if (rc != 0)
		return;
	pthread_detach(tid);
}
