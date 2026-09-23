const express = require('express');
const app = express();

// A simple array to store our request history
const requestHistory = [];

// YOUR CUSTOM MIDDLEWARE
// This logs the request and saves it to our history array
app.use((req, res, next) => {
    if (req.path === '/favicon.ico' || req.path === '/logs' || req.path ==='/clear'){
        return next();
    }

   
    // Keep only the last 5 requests
    if (requestHistory.length > 5) requestHistory.shift();
    
    
});


    const log = `${req.method} ${req.path} - ${new Date().toISOString()}`;
    
    console.log(log); // Prints to console
    requestHistory.push(log); // Stores in memory
    next();
// A route to view the history
app.get('/logs', (req, res) => {
    res.json({ recentRequests: requestHistory });
});

// A standard home route
app.get('/', (req, res) => {
    res.send('<h1>Request Tracker is running!</h1><p>Visit /logs to see the history.</p>');
});


app.get('/clear',(req,res)=>{
    requestHistory.length = 0;
    res.send(`<h1>History Cleared!</h1><p> The request history has been reset</p>`)
});
app.listen(3000, () => console.log('Server running on http://localhost:3000'));