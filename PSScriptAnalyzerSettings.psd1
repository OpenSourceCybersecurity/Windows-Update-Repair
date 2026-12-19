@{
    Severity     = @('Error', 'Warning')
    ExcludeRules = @(
        # Console output is the product: colored, human-readable status lines.
        'PSAvoidUsingWriteHost'
        # Internal helpers that only read are named for what they return; state changes go through Invoke-UFStep and dry run.
        'PSUseShouldProcessForStateChangingFunctions'
        # Repair and probe steps pass parameters into scriptblocks run by Invoke-UFStep, which this rule can't follow.
        'PSReviewUnusedParameter'
        # Internal helpers such as Get-UFFacts return collections; every exported command uses a singular noun.
        'PSUseSingularNouns'
    )
}
