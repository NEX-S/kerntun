obj-m := kerntun.o
kerntun-y := main.o udp.o tcp.o crypto.o netlink.o cc.o

KDIR ?= /lib/modules/$(shell uname -r)/build

all:
	$(MAKE) -C $(KDIR) M=$(CURDIR) modules

clean:
	$(MAKE) -C $(KDIR) M=$(CURDIR) clean
