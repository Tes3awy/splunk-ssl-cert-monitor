const path = require('path');
const TerserPlugin = require('terser-webpack-plugin');

module.exports = {
    mode: 'production',
    devtool: false,
    entry: {
        TestEndpointControl: path.resolve(__dirname, 'src/TestEndpointControl.jsx'),
    },
    experiments: {
        outputModule: true,
    },
    output: {
        path: path.resolve(__dirname, '../package/appserver/static/js/build/custom'),
        filename: '[name].js',
        library: {
            type: 'module',
        },
        clean: true,
    },
    module: {
        rules: [
            {
                test: /\.(js|jsx)$/,
                exclude: /node_modules/,
                use: {
                    loader: 'babel-loader',
                },
            },
        ],
    },
    resolve: {
        extensions: ['.js', '.jsx'],
    },
    optimization: {
        minimizer: [
            new TerserPlugin({
                extractComments: false,
            }),
        ],
    },
    performance: {
        maxEntrypointSize: 2 * 1024 * 1024,
        maxAssetSize: 2 * 1024 * 1024,
    },
};
