import com.sun.jersey.api.client.ClientResponse;
import com.sun.net.httpserver.HttpServer;
import org.apache.hadoop.conf.Configuration;
import org.apache.ranger.plugin.util.RangerRESTClient;
import org.junit.jupiter.api.Test;

import java.net.InetSocketAddress;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;

public class AdminFailoverTest {
    private static final class OrderedClient extends RangerRESTClient {
        OrderedClient(String urls) {
            super(urls, null, new Configuration());
            setLastKnownActiveUrlIndex(0);
        }
    }

    private static HttpServer server(AtomicInteger status, AtomicInteger count) throws Exception {
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", exchange -> {
            count.incrementAndGet();
            exchange.sendResponseHeaders(status.get(), -1);
            exchange.close();
        });
        server.start();
        return server;
    }

    @Test
    void subsequentDownloadsStartAtLastRespondingAdmin() throws Exception {
        AtomicInteger firstStatus = new AtomicInteger(503), secondStatus = new AtomicInteger(304);
        AtomicInteger firstCalls = new AtomicInteger(), secondCalls = new AtomicInteger();
        HttpServer first = server(firstStatus, firstCalls);
        HttpServer second = server(secondStatus, secondCalls);
        try {
            String urls = "http://127.0.0.1:" + first.getAddress().getPort()
                    + ",http://127.0.0.1:" + second.getAddress().getPort();
            RangerRESTClient client = new OrderedClient(urls);
            client.setMaxRetryAttempts(0);
            String path = "/service/plugins/secure/policies/download/greenplum";
            // RangerAdminRESTClient downloads through this three-argument overload.
            for (int code : new int[]{304, 403, 200}) {
                secondStatus.set(code == 200 ? 503 : code);
                if (code == 200) firstStatus.set(200);
                ClientResponse response = client.get(path, null, null);
                try {
                    assertEquals(code, response.getStatus());
                } finally {
                    response.close();
                }
                assertEquals(code == 200 ? 0 : 1, client.getLastKnownActiveUrlIndex());
            }
            assertEquals(2, firstCalls.get());
            assertEquals(3, secondCalls.get());
        } finally {
            second.stop(0);
            first.stop(0);
        }
    }
}
