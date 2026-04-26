package com.alpha.dpi.capture;

import org.pcap4j.core.*;
import java.util.List;

public class PacketCaptureService {

    private PcapNetworkInterface networkInterface;
    private PcapHandle handle;

    public static List<PcapNetworkInterface> listInterfaces() throws PcapNativeException {
        return Pcaps.findAllDevs();
    }

    public void selectInterface(int index) throws PcapNativeException {
        List<PcapNetworkInterface> interfaces = listInterfaces();
        this.networkInterface = interfaces.get(index);
    }

    public void startCapture(PacketListener listener)
            throws PcapNativeException, NotOpenException, InterruptedException {

        handle = networkInterface.openLive(
                65536,
                PcapNetworkInterface.PromiscuousMode.PROMISCUOUS,
                10
        );

        handle.loop(-1, listener);
    }
}