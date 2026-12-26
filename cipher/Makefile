.PHONY: all release debug clean

CXX = g++
CXXFLAGS_RELEASE = -O2 -Wall -std=c++17 -DNDEBUG
CXXFLAGS_DEBUG = -g -O0 -Wall -std=c++17
LDFLAGS = -lcryptopp

TARGET_RELEASE = cipher
TARGET_DEBUG = cipher_debug
SRC = cipher.cpp

all: release debug

release: $(TARGET_RELEASE)

$(TARGET_RELEASE): $(SRC)
	$(CXX) $(CXXFLAGS_RELEASE) $(SRC) -o $(TARGET_RELEASE) $(LDFLAGS)

debug: $(TARGET_DEBUG)

$(TARGET_DEBUG): $(SRC)
	$(CXX) $(CXXFLAGS_DEBUG) $(SRC) -o $(TARGET_DEBUG) $(LDFLAGS)

clean:
	rm -f $(TARGET_RELEASE) $(TARGET_DEBUG) *.o
