/*
 * ctl.c — userspace controller for /dev/pidhide
 *
 *   ./ctl hide <pid|self>
 *   ./ctl unhide <pid|all>
 *   ./ctl restore
 *   ./ctl list
 *
 * Build: gcc -O2 -Wall -o ctl ctl.c
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/ioctl.h>

#define PH_IOC_MAGIC   'p'
#define PH_IOC_HIDE    _IOW(PH_IOC_MAGIC, 1, int)
#define PH_IOC_UNHIDE  _IOW(PH_IOC_MAGIC, 2, int)
#define PH_IOC_RESTORE _IO (PH_IOC_MAGIC, 3)
#define PH_IOC_LIST    _IOR(PH_IOC_MAGIC, 4, int)
#define PH_MAX_HIDDEN  64

static int open_dev(void)
{
	int fd = open("/dev/pidhide", O_RDWR);

	if (fd < 0) {
		fprintf(stderr, "open /dev/pidhide: %s\n", strerror(errno));
		fprintf(stderr, "hint: sudo insmod pidhide.ko && "
				"sudo mknod /dev/pidhide c $(grep pidhide "
				"/proc/devices | awk '{print $1}') 0\n");
		exit(1);
	}
	return fd;
}

static int parse_pid(const char *s)
{
	if (!strcmp(s, "self"))
		return (int)getpid();
	if (!strcmp(s, "all") || !strcmp(s, "-1"))
		return -1;
	return atoi(s);
}

static void usage(void)
{
	fprintf(stderr,
		"usage: ctl <hide <pid|self> | unhide <pid|all> | restore | list>\n");
	exit(2);
}

int main(int argc, char **argv)
{
	int fd, pid, ret;

	if (argc < 2)
		usage();

	if (!strcmp(argv[1], "restore")) {
		fd = open_dev();
		if (ioctl(fd, PH_IOC_RESTORE, 0) < 0)
			fprintf(stderr, "restore: %s\n", strerror(errno));
		else
			printf("all hidden pids restored\n");
		close(fd);
		return 0;
	}

	if (!strcmp(argv[1], "list")) {
		pid_t buf[PH_MAX_HIDDEN];
		int i, n;

		fd = open_dev();
		memset(buf, 0, sizeof(buf));
		n = ioctl(fd, PH_IOC_LIST, buf);
		close(fd);
		if (n < 0) {
			fprintf(stderr, "list: %s\n", strerror(errno));
			return 1;
		}
		printf("%d hidden pid(s):\n", n);
		for (i = 0; i < n; i++)
			printf("  %d\n", buf[i]);
		return 0;
	}

	if (argc < 3)
		usage();
	pid = parse_pid(argv[2]);

	fd = open_dev();

	if (!strcmp(argv[1], "hide")) {
		ret = ioctl(fd, PH_IOC_HIDE, &pid);
		if (ret < 0 && errno == EALREADY)
			printf("pid %d already hidden\n", pid);
		else if (ret < 0)
			fprintf(stderr, "hide %d: %s\n", pid, strerror(errno));
		else
			printf("pid %d hidden\n", pid);
	} else if (!strcmp(argv[1], "unhide")) {
		if (pid == -1) {
			ret = ioctl(fd, PH_IOC_RESTORE, 0);
			if (ret < 0)
				fprintf(stderr, "unhide all: %s\n", strerror(errno));
			else
				printf("all pids unhidden\n");
		} else {
			ret = ioctl(fd, PH_IOC_UNHIDE, &pid);
			if (ret < 0)
				fprintf(stderr, "unhide %d: %s\n", pid, strerror(errno));
			else
				printf("pid %d unhidden\n", pid);
		}
	} else {
		close(fd);
		usage();
	}

	close(fd);
	return 0;
}
