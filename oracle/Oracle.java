package org.apache.ranger.plugin.policyengine;

import com.google.gson.GsonBuilder;
import org.junit.runner.JUnitCore;
import org.junit.runner.Request;
import org.junit.runner.Result;
import org.junit.runner.notification.Failure;

import java.io.Writer;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Map;

/** Observes real Ranger decisions from Apache's policy-engine fixtures. */
public final class Oracle {
    private static final List<Decision> decisions = new ArrayList<>();

    private static final class Decision {
        String suite;
        String name;
        int caseIndex;
        boolean determined;
        boolean allowed;
        boolean audited;
        int policyType;
        long policyId;
        Long policyVersion;
        // Getters preserve nullable values even when the backing map is absent.
        Map<String, Object> additionalInfo;
        String maskType;
        String maskCondition;
        String maskValue;
        String filterExpr;
        boolean maskEnabled;
        boolean rowFilterEnabled;
    }

    // The original test evaluates a suite's requests with parallelStream().
    static synchronized void capture(String resourcePath, String name, int caseIndex, RangerAccessResult actual) {
        Decision decision = new Decision();
        decision.suite = Path.of(resourcePath).getFileName().toString();
        decision.name = name;
        decision.caseIndex = caseIndex;
        decision.determined = actual.getIsAccessDetermined();
        decision.allowed = actual.getIsAllowed();
        decision.audited = actual.getIsAudited();
        decision.policyType = actual.getPolicyType();
        decision.policyId = actual.getPolicyId();
        decision.policyVersion = actual.getPolicyVersion();
        decision.additionalInfo = actual.getAdditionalInfo();
        decision.maskType = actual.getMaskType();
        decision.maskCondition = actual.getMaskCondition();
        decision.maskValue = actual.getMaskedValue();
        decision.filterExpr = actual.getFilterExpr();
        decision.maskEnabled = actual.isMaskEnabled();
        decision.rowFilterEnabled = actual.isRowFilterEnabled();
        decisions.add(decision);
    }

    private static void runSuite(Class<?> suite, String method) {
        Result result = new JUnitCore().run(Request.method(suite, method));
        for (Failure failure : result.getFailures()) {
            System.err.println(failure.getTrace());
        }
        if (!result.wasSuccessful() || result.getRunCount() != 1) {
            throw new IllegalStateException("JUnit failed in " + suite.getSimpleName() + "." + method);
        }
        System.out.println("PASS " + suite.getSimpleName() + "." + method);
    }

    public static void main(String[] args) throws Exception {
        FileTagRetrieverOracle.check();
        runSuite(MultiSourceUserStoreOracle.class, "fileRoleAndHttpSources");
        runSuite(FileOrderOracle.class, "sourceAndCacheOrder");
        runSuite(RoleOrderOracle.class, "sourceAndCacheOrder");
        runSuite(RoleDecoderOracle.class, "sourceReaders");
        runSuite(RoleDecoderOracle.class, "roleMetadata");
        runSuite(UserStoreDedupOracle.class, "publicDecisionsAcrossReadersAndCache");
        runSuite(CollectionPoliciesOracle.class, "greenplumCollectionPolicies");
        runSuite(DirectEvalOracle.class, "greenplumLiteralEvalPolicies");
        runSuite(DirectEvalOracle.class, "greenplumFunctionLiterals");
        runSuite(DirectEvalOracle.class, "greenplumFunctionValueFrontier");
        runSuite(DirectEvalOracle.class, "greenplumUnresolvedFunctionSources");
        runSuite(DirectEvalOracle.class, "greenplumRuntimeEval");
        runSuite(DirectEvalOracle.class, "greenplumEvalArguments");
        runSuite(DirectEvalOracle.class, "greenplumStaticConditionSyntax");
        runSuite(DirectEvalOracle.class, "greenplumLegacySyntax");
        runSuite(DirectEvalOracle.class, "greenplumExpressionClosureIf");
        runSuite(DirectEvalOracle.class, "greenplumMissingCtxMembers");
        runSuite(DirectEvalOracle.class, "greenplumForEachControls");
        runSuite(DirectEvalOracle.class, "greenplumGroupHostValues");
        runSuite(DirectEvalOracle.class, "greenplumStringRoleEnumeration");
        runSuite(DirectEvalOracle.class, "greenplumLocalStringCounts");
        runSuite(DirectEvalOracle.class, "greenplumEvalDeclarations");
        runSuite(DirectEvalOracle.class, "globalScriptBindings");
        runSuite(org.apache.ranger.plugin.policyengine.ScriptBindingsOracle.class, "scriptResultsAcrossBindings");
        runSuite(StringsIdentityOracle.class, "repeatedAndIndependentStringReferences");
        runSuite(org.apache.ranger.authz.embedded.RuntimeEvalLifecycle.class, "declaredLocalsAcrossTenants");
        runSuite(org.apache.ranger.authz.embedded.StaticConditionLifecycle.class, "syntaxAcrossPolicyDeltas");
        runSuite(org.apache.ranger.authz.embedded.RuntimeEvalLifecycle.class, "perRequestAndGeneration");
        runSuite(TestPolicyEngineForDeltas.class, "testPolicyEngine_hdfs_incremental_delete");
        DeltaOracle.capture();
        runSuite(EvaluatorStateOracle.class, "unchangedEvaluatorState");
        runSuite(EvaluatorStateOracle.class, "definitionInDeltaAndCache");
        runSuite(EvaluatorStateOracle.class, "auditAndTagAssociationAfterCacheRestore");
        runSuite(TagRepositoryOracle.class, "repositoryTransitions");
        runSuite(TagRepositoryOracle.class, "tagAssignmentsFollowEnricherOwner");
        runSuite(ProviderSwitchOracle.class, "assignmentsAndDecisions");
        runSuite(TagRetrieverSwitchOracle.class, "automaticAndExplicitAssignments");
        runSuite(org.apache.ranger.authz.embedded.UserRetrieverSwitchOracle.class, "automaticAndExplicitUserAttributes");
        runSuite(TestPolicyEngine.class, "testPolicyEngine_hdfs_incremental_update_for_wildcard_evaluators");
        SnapshotUpdateOracle.capture("test_policyengine_hdfs_incremental_update_for_wildcard_evaluators.json");
        SnapshotUpdateOracle.capture("greenplum_wildcard_tag_zone_update.json");
        for (String method : List.of("testPolicyEngine_PolicyPriority", "testPolicyEngine_with_roles",
                "testPolicyEngin_policyWithAdditionalResources", "testPolicyEngine_hiveMasking",
                "testPolicyEngine_hiveMaskingWithReqExpressions", "testPolicyEngine_resourceWithReqExpressions",
                "testPolicyEngine_conditions", "testPolicyEngine_policylevel_conditions",
                "testPolicyEngine_owner", "testPolicyEngine_auditExcludeUsersGroupsRoles", "testPolicyEngine_auditFilterHive",
                "testPolicyEngine_superUserGroups", "testPolicyEngine_superUserAccess",
                "testPolicyEngine_descendant_tags", "testPolicyEngine_descendantTagsDeny", "testPolicyEngine_hiveTagMasking",
                "testResourceHierarchyTags", "testPolicyEngine_hive_with_partial_resource_policies",
                "testPolicyEngine_with_owner", "testPolicyEngine_temporary", "testPolicyEngine_hive",
                "testMultipleAccessAuthorization", "testPolicyEngin_markerAccessTypes", "testPolicyEngine_geo",
                "testPolicyEngine_hdfs_allaudit", "testPolicyEngine_hdfs_noaudit",
                "testPolicyEngine_auditFilterHdfs", "testPolicyEngine_hdfs_resourcespec", "testPolicyEngine_hdfs",
                "testPolicyEngine_hdfsForTag", "testPolicyEngine_hdfsForZones",
                "testPolicyEngine_hive_incremental_add", "testPolicyEngine_hive_incremental_delete",
                "testPolicyEngine_hive_incremental_update", "testPolicyEngine_hdfs_incremental_update",
                "testPolicyEngine_hiveForTag", "testPolicyEngine_hbase", "testPolicyEngine_hbase_with_multiple_matching_policies",
                "testPolicyEngine_hbase_namespace", "testPolicyEngine_hbaseForTag_filebased",
                "testPolicyEngine_hiveForTag_filebased", "testPolicyEngine_hiveForShowDatabases",
                "testPolicyEngine_atlas", "testPolicyEngine_aws", "testAnyResourceAccess_Kafka", "testAnyResourceAccess_S3")) {
            runSuite(TestPolicyEngine.class, method);
            runSuite(ObservedPolicyEngineTest.class, method);
        }
        runSuite(TestPolicyEngine.class, "testPolicyEngine_hive_mutex_conditions");
        runSuite(TestPolicyEngine.class, "testPolicyEngine_resourceAccessInfo");
        runSuite(ObservedPolicyEngineTest.class, "testGreenplumAccess");
        runSuite(ObservedPolicyEngineTest.class, "testGreenplumConditions");
        runSuite(ObservedPolicyEngineTest.class, "testGreenplumMatchers");
        runSuite(ObservedPolicyEngineTest.class, "testGreenplumComposite");
        runSuite(CompositeInitializationOracle.class, "initializedCompositeDecision");
        runSuite(ObservedPolicyEngineTest.class, "testGreenplumPrograms");
        runSuite(ObservedPolicyEngineTest.class, "testGreenplumEvaluatorOrder");
        runSuite(org.apache.ranger.plugin.contextenricher.TestTagEnricher.class, "testTagEnricher_hive");
        runSuite(org.apache.ranger.plugin.contextenricher.TestTagEnricher.class, "testRangerTagsForEvalSort");
        runSuite(TagsOracle.class, "observeApacheTagMatches");
        runSuite(TagsOracle.class, "greenplumTagPolicies");
        runSuite(TagsOracle.class, "greenplumTagScripts");
        runSuite(TagsOracle.class, "greenplumTransforms");
        runSuite(TagsOracle.class, "greenplumZones");
        runSuite(TagsOracle.class, "greenplumPathTags");
        runSuite(GeneratedCorpus.class, "greenplumCorpus");
        runSuite(ScheduleCalendarOracle.class, "recurringWindowsAroundClockChanges");
        runSuite(PinnedZoneOracle.class, "validityScheduleZoneOffsets");
        runSuite(RequestScriptOracle.class, "requestScriptValues");
        runSuite(RequestScriptOracle.class, "missingGroupAttributeMapping");
        runSuite(KerberosNameOracle.class, "authToLocal");
        runSuite(RequestProcessorOracle.class, "preprocessingAndRegex");
        runSuite(PrincipalMappingOracle.class, "greenplumPrincipalMapping");
        runSuite(ContinuedPrincipalOracle.class, "identityAcrossPermissionsAndSubresources");
        runSuite(NameCaseOracle.class, "caseMappingAndFinalSigma");
        runSuite(NameCaseOracle.class, "allScalarWordContexts");
        runSuite(NameCaseOracle.class, "localeContextScalars");
        runSuite(NameCaseOracle.class, "greenplumCasedPrincipals");
        runSuite(RegexCorpusOracle.class, "generatedJavaPatternCorpus");
        runSuite(GraphemeOracle.class, "graphemeOffsetsAndReplacements");
        runSuite(BackreferenceOracle.class, "caseInsensitiveBackreferences");
        runSuite(BackreferenceOracle.class, "greenplumMappedPrincipals");
        runSuite(EmptyAssertionOracle.class, "utf16PositionsAndReplacements");
        runSuite(EmptyAssertionOracle.class, "greenplumAssertionPrincipals");
        runSuite(CanonicalOracle.class, "canonicalClasses");
        runSuite(CanonicalOracle.class, "greenplumCanonicalPrincipals");
        runSuite(LookbehindOracle.class, "forwardSearchAndCaptureLifetime");
        runSuite(LookbehindOracle.class, "greenplumLookbehindPrincipals");
        runSuite(SurrogateOracle.class, "surrogateAtomsAndChains");
        runSuite(CompoundUTF16Oracle.class, "compoundUnpairedInput");
        runSuite(CompoundUTF16Oracle.class, "supplementaryLiterals");
        runSuite(CompoundUTF16Oracle.class, "graphemeAtoms");
        runSuite(CompoundUTF16Oracle.class, "compoundGraphemeBoundaries");
        runSuite(CompoundUTF16Oracle.class, "canonicalAtoms");
        runSuite(CompoundUTF16Oracle.class, "graphemeLookbehind");
        runSuite(CompoundUTF16Oracle.class, "wrappedLookbehindWidths");
        runSuite(SurrogateOracle.class, "greenplumRecoveredPrincipals");
        runSuite(GeolocationOracle.class, "localLookupAndReload");
        runSuite(org.apache.ranger.authz.embedded.PermissionsOracle.class, "resourcePermissions");
        runSuite(org.apache.ranger.authz.embedded.RoleResolutionOracle.class, "summariesFollowEvaluatorLifetime");
        runSuite(org.apache.ranger.authz.embedded.RoleBootstrapOracle.class, "startBeforeRoleSnapshot");
        runSuite(org.apache.ranger.authz.embedded.TagBootstrapOracle.class, "policiesBeforeTagAssignments");
        runSuite(org.apache.ranger.authz.embedded.TagAdminRefreshOracle.class, "conditionalTagDownloads");
        runSuite(org.apache.ranger.authz.embedded.TypedDefinitionOracle.class, "liveAndRestored");
        runSuite(org.apache.ranger.authz.embedded.TypedObligationsOracle.class, "publicResultsAcrossRefreshAndRestore");
        runSuite(org.apache.ranger.authz.embedded.ValidTypedTreeOracle.class, "reloadValidResourceHierarchies");
        runSuite(org.apache.ranger.authz.embedded.AuthorizationOracle.class, "releaseEmbeddedTests");
        runSuite(org.apache.ranger.authz.embedded.AuthorizationOracle.class, "authorizationResponses");
        runSuite(org.apache.ranger.authz.embedded.AuthorizationOracle.class, "evalPolicyProfile");
        runSuite(org.apache.ranger.authz.embedded.ImplicitUserStoreOracle.class, "implicitUserStoreProfiles");
        runSuite(org.apache.ranger.authz.embedded.CustomConditionsOptionOracle.class, "embeddedOptionMatrix");
        for (String method : List.of("testValiditySchedulerInvalid", "testValiditySchedulerValid",
                "testValiditySchedulerApplicable")) {
            runSuite(TestPolicyEngine.class, method);
        }
        decisions.sort(Comparator.comparing((Decision d) -> d.suite)
                .thenComparingInt(d -> d.caseIndex).thenComparingInt(d -> d.policyType));
        Path results = Path.of("/results");
        Files.createDirectories(results);
        Path temporary = Files.createTempFile(results, "java-", ".tmp");
        try {
            try (Writer writer = Files.newBufferedWriter(temporary)) {
                new GsonBuilder().serializeNulls().disableHtmlEscaping().setPrettyPrinting()
                    .create().toJson(decisions, writer);
            }
            Files.move(temporary, results.resolve("java.json"), StandardCopyOption.REPLACE_EXISTING);
        } finally {
            Files.deleteIfExists(temporary);
        }
    }
}
