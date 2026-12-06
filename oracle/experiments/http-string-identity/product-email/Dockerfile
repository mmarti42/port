FROM http-reference AS role-user-order
COPY oracle/experiments/http-string-identity/email-sources/ /email/
COPY oracle/experiments/http-string-identity/product-email/ /product/
COPY testdata/greenplum/file-user-order/ /fixtures/file-user-order/
COPY testdata/greenplum/role-user-order/ /fixtures/role-user-order/
COPY testdata/greenplum/userstore/role-reader-pair.json testdata/greenplum/userstore/role-reader-http.json testdata/greenplum/userstore/role-option-pair.json testdata/greenplum/userstore/role-option-http.json /fixtures/userstore/
ENTRYPOINT ["sh", "/product/run.sh"]
CMD ["role-user-order"]

FROM role-user-order AS verifier
COPY oracle/experiments/http-string-identity/data/ /data/
COPY testdata/greenplum/requestscripts/email-origins/ /fixtures/email-origins/
CMD []
