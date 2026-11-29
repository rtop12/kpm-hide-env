ifndef TARGET_COMPILE
    $(error TARGET_COMPILE not set)
endif

ifndef KP_DIR
    KP_DIR = ../KernelPatch
endif

CC = $(TARGET_COMPILE)gcc

INCLUDE_DIRS := . include patch/include linux/include \
                linux/arch/arm64/include \
                linux/tools/arch/arm64/include

INCLUDE_FLAGS := $(foreach dir,$(INCLUDE_DIRS),-I$(KP_DIR)/kernel/$(dir))
INCLUDE_FLAGS += -I./src

SRCS := $(wildcard src/*.c)
OBJS := $(SRCS:.c=.o)

MODULE := hide_env.kpm

all: $(MODULE)

$(MODULE): $(OBJS)
	$(CC) -r -o $@ $(OBJS)

src/%.o: src/%.c src/kpm.h
	$(CC) $(CFLAGS) $(INCLUDE_FLAGS) -c -O2 -fno-stack-protector -o $@ $<

clean:
	rm -f $(MODULE) $(OBJS)

.PHONY: all clean
