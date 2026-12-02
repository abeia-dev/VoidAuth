package dev.voidauth.core;

import java.util.UUID;

public interface VoidAuthProfileVerifier {
    enum Status { PREMIUM, OFFLINE, VERIFIED, INVALID, UNAVAILABLE }
    record Result(Status status, UUID uuid, String name) { }

    Result lookup(String name);
    Result hasJoined(String name, UUID expectedUuid, String serverIdHash);
}
