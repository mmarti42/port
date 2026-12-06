FROM oracle-image AS parity
COPY oracle/remote-client/ /oracle/remote-client/
ADD --checksum=sha256:c57e1692bd54fbe1377f8a74aec775650539da6054c93467ab7e0d25a2a0b4c2 https://repo.maven.apache.org/maven2/org/apache/ranger/authz-remote/2.9.0/authz-remote-2.9.0.jar /oracle/remote-client/authz-remote.jar
RUN sh /oracle/remote-client/verify
COPY testdata/apache/ /fixtures/
COPY testdata/greenplum/ /fixtures/
RUN mkdir -p /results
ENTRYPOINT ["ranger-oracle"]
