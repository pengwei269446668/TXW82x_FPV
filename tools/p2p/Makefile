APP = ../../project/app
CFLAGS ?= -O2 -Wall -Wextra
CPPFLAGS += -I$(APP) -DP2P_HOST
LDLIBS += -lmbedtls -lmbedx509 -lmbedcrypto

viewer: viewer.c $(APP)/p2p_link.c $(APP)/p2p_link.h
	$(CC) $(CPPFLAGS) $(CFLAGS) -DP2P_VIEWER $(filter %.c,$^) $(LDFLAGS) $(LDLIBS) -o $@
