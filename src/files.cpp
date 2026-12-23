#include "files.h"
#include "common.h"
#include "errors.h"
#include "handles.h"
#include "strutil.h"

#include <algorithm>
#include <cerrno>
#include <climits>
#include <csignal>
#include <cstddef>
#include <cstdio>
#include <ctime>
#include <dirent.h>
#include <fcntl.h>
#include <map>
#include <mutex>
#include <optional>
#include <string>
#include <strings.h>
#include <sys/stat.h>
#include <system_error>
#include <unistd.h>
#include <unordered_map>
#include <utility>

kernel32::FsObject::~FsObject() {
	int fd = std::exchange(this->fd, -1);
	if (fd >= 0 && closeOnDestroy) {
		close(fd);
	}
	if (deletePending && !canonicalPath.empty()) {
		if (unlink(canonicalPath.c_str()) != 0) {
			perror("Failed to delete file on close");
		}
	}
}

namespace files {

static std::vector<std::string> splitList(const std::string &value, char delimiter) {
	std::vector<std::string> entries;
	size_t start = 0;
	while (start <= value.size()) {
		size_t end = value.find(delimiter, start);
		if (end == std::string::npos) {
			end = value.size();
		}
		entries.emplace_back(value.substr(start, end - start));
		if (end == value.size()) {
			break;
		}
		start = end + 1;
	}
	return entries;
}

static std::string toWindowsPathEntry(const std::string &entry) {
	if (entry.empty()) {
		return {};
	}
	bool looksWindows =
		entry.find('\\') != std::string::npos || (entry.size() >= 2 && entry[1] == ':' && entry[0] != '/');
	if (looksWindows) {
		std::string normalized = entry;
		std::replace(normalized.begin(), normalized.end(), '/', '\\');
		return normalized;
	}
	return pathToWindows(std::filesystem::path(entry));
}

static std::string toHostPathEntry(const std::string &entry) {
	if (entry.empty()) {
		return {};
	}
	auto converted = pathFromWindows(entry.c_str());
	if (!converted.empty()) {
		return converted.string();
	}
	std::string normalized = entry;
	std::replace(normalized.begin(), normalized.end(), '\\', '/');
	return normalized;
}

static RTL_USER_PROCESS_PARAMETERS *processParameters() {
	return fromGuestPtr<RTL_USER_PROCESS_PARAMETERS>(wibo::processPeb->ProcessParameters);
}

// Strip the Windows trailing-dot "no extension" convention from each path
// component. Windows treats "foo." and "foo" as the same filename — the
// trailing dot means "no extension" — and many NT-era tools rely on that
// equivalence (notably NMAKE's @<< temp response files like "nm12345."
// and older makefile directives like "!INCLUDE .\sources."). Linux
// filesystems rarely carry a literal trailing-dot name, so normalize
// before our lookup / case-insensitive fallback runs.
static std::string stripTrailingDots(const std::string &s) {
	std::string out;
	out.reserve(s.size());
	size_t i = 0;
	while (i < s.size()) {
		size_t start = i;
		while (i < s.size() && s[i] != '/') {
			i++;
		}
		size_t end = i;
		size_t len = end - start;
		// Leave "." and ".." untouched.
		bool isDotDir = (len == 1 && s[start] == '.') ||
						(len == 2 && s[start] == '.' && s[start + 1] == '.');
		if (!isDotDir) {
			while (end > start && s[end - 1] == '.') {
				end--;
			}
		}
		out.append(s, start, end - start);
		if (i < s.size()) {
			out.push_back('/');
			i++;
		}
	}
	return out;
}

std::filesystem::path pathFromWindows(const char *inStr) {
	// Convert to forward slashes
	std::string str = inStr;
	std::replace(str.begin(), str.end(), '\\', '/');

	// Remove "//?/" prefix
	if (str.rfind("//?/", 0) == 0) {
		str.erase(0, 4);
	}

	// Remove the drive letter
	if (str.rfind("z:/", 0) == 0 || str.rfind("Z:/", 0) == 0 || str.rfind("c:/", 0) == 0 || str.rfind("C:/", 0) == 0) {
		str.erase(0, 2);
	}

	// Apply Windows trailing-dot normalization per path component.
	str = stripTrailingDots(str);

	// Return as-is if it exists, else traverse the filesystem looking for
	// a path that matches case insensitively
	std::filesystem::path path = std::filesystem::path(str).lexically_normal();
	if (std::filesystem::exists(path)) {
		return path;
	}

	std::filesystem::path newPath = ".";
	bool followingExisting = true;
	for (const auto &component : path) {
		std::filesystem::path newPath2 = newPath / component;
		if (followingExisting && !std::filesystem::exists(newPath2) &&
			(component != ".." && component != "." && component != "")) {
			followingExisting = false;
			std::error_code ec;
			std::filesystem::directory_iterator iter{newPath, ec};
			if (!ec) {
				for (std::filesystem::path entry : iter) {
					if (strcasecmp(entry.filename().c_str(), component.c_str()) == 0) {
						followingExisting = true;
						newPath2 = entry;
						break;
					}
				}
			}
		}
		newPath = newPath2;
	}
	if (followingExisting) {
		DEBUG_LOG("Resolved case-insensitive path: %s\n", newPath.c_str());
	} else {
		DEBUG_LOG("Failed to resolve path: %s\n", newPath.c_str());
	}

	return newPath;
}

std::string pathToWindows(const std::filesystem::path &path) {
	std::string str = path.lexically_normal();

	if (path.is_absolute()) {
		str.insert(0, "Z:");
	}

	std::replace(str.begin(), str.end(), '/', '\\');
	return str;
}

IOResult read(FileObject *file, void *buffer, size_t bytesToRead, const std::optional<off_t> &offset,
			  bool updateFilePointer) {
	IOResult result{};
	if (!file || !file->valid()) {
		result.unixError = EBADF;
		return result;
	}
	if (bytesToRead == 0) {
		return result;
	}

	// Sanity check: if no offset is given, we must update the file pointer
	assert(offset.has_value() || updateFilePointer);

	if (file->isPipe) {
		std::lock_guard lk(file->m);
		size_t chunk = bytesToRead > SSIZE_MAX ? SSIZE_MAX : bytesToRead;
		uint8_t *in = static_cast<uint8_t *>(buffer);
		ssize_t rc;
		while (true) {
			rc = ::read(file->fd, in, chunk);
			if (rc == -1 && errno == EINTR) {
				continue;
			}
			break;
		}
		if (rc == -1) {
			result.unixError = errno ? errno : EIO;
			return result;
		}
		if (rc == 0) {
			result.reachedEnd = true;
			return result;
		}
		result.bytesTransferred = static_cast<size_t>(rc);
		return result;
	}

	const auto doRead = [&](off_t pos) {
		size_t total = 0;
		size_t remaining = bytesToRead;
		uint8_t *in = static_cast<uint8_t *>(buffer);
		while (remaining > 0) {
			size_t chunk = remaining > SSIZE_MAX ? SSIZE_MAX : remaining;
			ssize_t rc = pread(file->fd, in + total, chunk, pos);
			if (rc == -1) {
				if (errno == EINTR) {
					continue;
				}
				result.unixError = errno ? errno : EIO;
				break;
			}
			if (rc == 0) {
				result.reachedEnd = true;
				break;
			}
			total += static_cast<size_t>(rc);
			remaining -= static_cast<size_t>(rc);
			pos += rc;
		}
		result.bytesTransferred = total;
	};

	if (updateFilePointer || !offset.has_value()) {
		std::lock_guard lk(file->m);
		const off_t pos = offset.value_or(file->filePos);
		doRead(pos);
		if (updateFilePointer) {
			file->filePos = pos + static_cast<off_t>(result.bytesTransferred);
		}
	} else {
		doRead(*offset);
	}

	return result;
}

IOResult write(FileObject *file, const void *buffer, size_t bytesToWrite, const std::optional<off_t> &offset,
			   bool updateFilePointer) {
	IOResult result{};
	if (!file || !file->valid()) {
		result.unixError = EBADF;
		return result;
	}
	if (bytesToWrite == 0) {
		return result;
	}

	// Sanity check: if no offset is given, we must update the file pointer
	assert(offset.has_value() || updateFilePointer);

	if (file->appendOnly || file->isPipe) {
		std::lock_guard lk(file->m);
		size_t total = 0;
		size_t remaining = bytesToWrite;
		const uint8_t *in = static_cast<const uint8_t *>(buffer);
		while (remaining > 0) {
			size_t chunk = remaining > SSIZE_MAX ? SSIZE_MAX : remaining;
			ssize_t rc = ::write(file->fd, in + total, chunk);
			if (rc == -1) {
				if (errno == EINTR) {
					continue;
				}
				result.unixError = errno ? errno : EIO;
				break;
			}
			if (rc == 0) {
				break;
			}
			total += static_cast<size_t>(rc);
			remaining -= static_cast<size_t>(rc);
		}
		result.bytesTransferred = total;
		if (updateFilePointer) {
			off_t pos = file->isPipe ? 0 : lseek(file->fd, 0, SEEK_CUR);
			if (pos >= 0) {
				file->filePos = pos;
			} else if (result.unixError == 0) {
				result.unixError = errno ? errno : EIO;
			}
		}
		return result;
	}

	auto doWrite = [&](off_t pos) {
		size_t total = 0;
		size_t remaining = bytesToWrite;
		const uint8_t *in = static_cast<const uint8_t *>(buffer);
		while (remaining > 0) {
			size_t chunk = remaining > SSIZE_MAX ? SSIZE_MAX : remaining;
			ssize_t rc = pwrite(file->fd, in + total, chunk, pos);
			if (rc == -1) {
				if (errno == EINTR) {
					continue;
				}
				result.unixError = errno ? errno : EIO;
				break;
			}
			if (rc == 0) {
				break;
			}
			total += static_cast<size_t>(rc);
			remaining -= static_cast<size_t>(rc);
			pos += rc;
		}
		result.bytesTransferred = total;
	};

	if (updateFilePointer || !offset.has_value()) {
		std::lock_guard lk(file->m);
		const off_t pos = offset.value_or(file->filePos);
		doWrite(pos);
		if (updateFilePointer) {
			file->filePos = pos + static_cast<off_t>(result.bytesTransferred);
		}
	} else {
		doWrite(*offset);
	}

	return result;
}

HANDLE getStdHandle(DWORD nStdHandle) {
	switch (nStdHandle) {
	case STD_INPUT_HANDLE:
		return processParameters()->StandardInput;
	case STD_OUTPUT_HANDLE:
		return processParameters()->StandardOutput;
	case STD_ERROR_HANDLE:
		return processParameters()->StandardError;
	default:
		return INVALID_HANDLE_VALUE;
	}
}

BOOL setStdHandle(DWORD nStdHandle, HANDLE hHandle) {
	switch (nStdHandle) {
	case STD_INPUT_HANDLE:
		processParameters()->StandardInput = hHandle;
		break;
	case STD_OUTPUT_HANDLE:
		processParameters()->StandardOutput = hHandle;
		break;
	case STD_ERROR_HANDLE:
		processParameters()->StandardError = hHandle;
		break;
	default:
		return 0; // fail
	}
	return 1; // success
}

void init() {
	signal(SIGPIPE, SIG_IGN);
	auto &handles = wibo::handles();
	auto stdinObject = make_pin<FileObject>(STDIN_FILENO);
	stdinObject->closeOnDestroy = false;
	processParameters()->StandardInput = handles.alloc(std::move(stdinObject), FILE_GENERIC_READ, 0);
	auto stdoutObject = make_pin<FileObject>(STDOUT_FILENO);
	stdoutObject->closeOnDestroy = false;
	stdoutObject->appendOnly = true;
	processParameters()->StandardOutput = handles.alloc(std::move(stdoutObject), FILE_GENERIC_WRITE, 0);
	auto stderrObject = make_pin<FileObject>(STDERR_FILENO);
	stderrObject->closeOnDestroy = false;
	stderrObject->appendOnly = true;
	processParameters()->StandardError = handles.alloc(std::move(stderrObject), FILE_GENERIC_WRITE, 0);
}

std::optional<std::filesystem::path> findCaseInsensitiveFile(const std::filesystem::path &directory,
															 const std::string &filename) {
	return findFirstCaseInsensitiveFile(directory, std::span(&filename, 1));
}

namespace {

struct DirListing {
	timespec mtime;
	std::unordered_map<std::string, std::string> names; // lowercase -> first entry with that spelling
};

std::mutex dirCacheMutex;
std::map<std::pair<dev_t, ino_t>, DirListing> dirCache;

bool operator==(const timespec &a, const timespec &b) { return a.tv_sec == b.tv_sec && a.tv_nsec == b.tv_nsec; }
bool operator<(const timespec &a, const timespec &b) {
	return a.tv_sec < b.tv_sec || (a.tv_sec == b.tv_sec && a.tv_nsec < b.tv_nsec);
}

timespec modificationTime(const struct stat &st) {
#ifdef __APPLE__
	return st.st_mtimespec;
#else
	return st.st_mtim;
#endif
}

// Current time, no finer than the file system's timestamps.
timespec coarseNow() {
	timespec now{};
#ifdef __APPLE__
	now.tv_sec = time(nullptr); // HFS+ stores whole seconds
#else
	clock_gettime(CLOCK_REALTIME_COARSE, &now);
#endif
	return now;
}

} // namespace

// Directory listings are cached by inode and reused while the directory's mtime is unchanged. A listing is
// cached only if its mtime predates the scan, so a change in the same timestamp tick forces a rescan.
std::optional<std::filesystem::path> findFirstCaseInsensitiveFile(const std::filesystem::path &directory,
																  std::span<const std::string> filenames) {
	if (directory.empty() || filenames.empty()) {
		return std::nullopt;
	}
	int fd = open(directory.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (fd < 0) {
		return std::nullopt;
	}
	struct stat st{};
	if (fstat(fd, &st) != 0) {
		close(fd);
		return std::nullopt;
	}

	const timespec mtime = modificationTime(st);
	std::optional<std::string> found;
	bool listed = true;
	{
		std::lock_guard lock(dirCacheMutex);
		auto key = std::make_pair(st.st_dev, st.st_ino);
		auto it = dirCache.find(key);
		DirListing fresh;
		const DirListing *listing = it != dirCache.end() && it->second.mtime == mtime ? &it->second : nullptr;
		if (!listing) {
			const timespec now = coarseNow();
			fresh.mtime = mtime;
			DIR *dir = fdopendir(fd);
			listed = dir != nullptr;
			if (dir) {
				fd = -1;
				errno = 0;
				while (dirent *entry = readdir(dir)) {
					std::string lower = entry->d_name;
					toLowerInPlace(lower);
					fresh.names.try_emplace(std::move(lower), entry->d_name);
				}
				listed = errno == 0;
				closedir(dir);
			}
			if (listed && mtime < now) {
				listing = &dirCache.insert_or_assign(key, std::move(fresh)).first->second;
			} else {
				dirCache.erase(key);
				listing = listed ? &fresh : nullptr;
			}
		}
		for (size_t i = 0; listing && i < filenames.size() && !found; ++i) {
			std::string lower = filenames[i];
			toLowerInPlace(lower);
			if (auto m = listing->names.find(lower); m != listing->names.end()) {
				found = m->second;
			}
		}
	}
	if (fd >= 0) {
		close(fd);
	}
	if (found) {
		return canonicalPath(directory / *found);
	}
	// A complete listing is authoritative for plain names; fall back to the host for anything else.
	std::error_code ec;
	for (const auto &name : filenames) {
		if ((!listed || name.find('/') != std::string::npos) && std::filesystem::exists(directory / name, ec)) {
			return canonicalPath(directory / name);
		}
	}
	return std::nullopt;
}

std::filesystem::path canonicalPath(const std::filesystem::path &path) {
	std::error_code ec;
	auto canonical = std::filesystem::weakly_canonical(path, ec);
	if (!ec) {
		return canonical;
	}
	return std::filesystem::absolute(path);
}

std::string hostPathListToWindows(const std::string &value) {
	if (value.empty()) {
		return value;
	}
	char delimiter = value.find(';') != std::string::npos ? ';' : ':';
	auto entries = splitList(value, delimiter);
	std::string result;
	for (size_t i = 0; i < entries.size(); ++i) {
		if (i != 0) {
			result.push_back(';');
		}
		if (!entries[i].empty()) {
			result += toWindowsPathEntry(entries[i]);
		}
	}
	return result;
}

std::string windowsPathListToHost(const std::string &value) {
	if (value.empty()) {
		return value;
	}
	auto entries = splitList(value, ';');
	std::string result;
	for (size_t i = 0; i < entries.size(); ++i) {
		if (i != 0) {
			result.push_back(':');
		}
		if (!entries[i].empty()) {
			result += toHostPathEntry(entries[i]);
		}
	}
	return result;
}
} // namespace files
