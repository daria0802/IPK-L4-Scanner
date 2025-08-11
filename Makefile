CC = gcc
CFLAGS = -Wall -Wextra -g
LDFLAGS = -pthread
TARGET = ipk-l4-scan

SRC_DIR = src
OBJ_DIR = obj

SRC = $(SRC_DIR)/main.c $(SRC_DIR)/args_parser.c $(SRC_DIR)/scanner.c $(SRC_DIR)/tcp_scan.c $(SRC_DIR)/udp_scan.c $(SRC_DIR)/network_utils.c
OBJ = $(SRC:$(SRC_DIR)/%.c=$(OBJ_DIR)/%.o)

$(OBJ_DIR)/%.o: $(SRC_DIR)/%.c
	@mkdir -p $(OBJ_DIR) 
	$(CC) $(CFLAGS) -c $< -o $@

all: $(TARGET)

$(TARGET): $(OBJ)
	$(CC) $(CFLAGS) $(OBJ) -o $(TARGET) $(LDFLAGS)

clean:
	rm -f $(OBJ) $(TARGET)
	rm -rf $(OBJ_DIR)

